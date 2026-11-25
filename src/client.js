/**
 * WscallClient - High-performance WebSocket RPC client for the WSCALL framework.
 *
 * Features:
 * - Binary frame protocol with optional ChaCha20/AES-256-GCM encryption
 * - Automatic reconnection with exponential backoff + jitter
 * - Heartbeat keep-alive (ping/pong) — control-frame based, so it only runs on
 *   Node's `ws`; browsers get no `ping()`/`pong`, and there the SDK leaves
 *   liveness to close/error events and the server's own idle timeout
 * - Concurrent request/response correlation via pending maps
 * - Event subscription with concurrent handler dispatch
 * - Event ACK support
 * - Connection lifecycle hooks
 */

import {
  FrameCodec,
  EncryptionKind,
  MessageType,
  K_API_RESPONSE,
  K_EVENT_EMIT,
  K_EVENT_ACK,
  K_AUTH_RESPONSE,
  buildApiRequest,
  buildEventEmit,
  buildEventAck,
  buildAuthRequest,
  ProtocolError,
  generateEcdhKeypair,
  parsePeerPublic,
  deriveEcdhSessionKey,
} from './protocol.js';

// ─── Constants ────────────────────────────────────────────────────────────────

const HEARTBEAT_INTERVAL_MS = 15_000;
const IDLE_TIMEOUT_MS = 45_000;
const DEFAULT_TIMEOUT_MS = 10_000;
const RECONNECT_BASE_DELAY_MS = 3_000;
const RECONNECT_MAX_DELAY_MS = 30_000;
/** Timeout for the auth handshake (AuthRequest -> AuthResponse). */
const AUTH_TIMEOUT_MS = 10_000;

// ─── Errors ───────────────────────────────────────────────────────────────────

export class ClientError extends Error {
  constructor(message, code = 'CLIENT_ERROR', details = undefined) {
    super(message);
    this.name = 'ClientError';
    this.code = code;
    this.details = details;
  }

  static disconnected() {
    return new ClientError('Client disconnected', 'DISCONNECTED');
  }

  static timeout() {
    return new ClientError('Request timed out', 'TIMEOUT');
  }

  static connectionClosed(reason) {
    return new ClientError(`Connection closed: ${reason}`, 'CONNECTION_CLOSED');
  }

  static remote(errorPayload) {
    return new ClientError(
      errorPayload?.message || 'Remote error',
      errorPayload?.code || 'REMOTE_ERROR',
      errorPayload
    );
  }

  static authFailed(errorPayload) {
    return new ClientError(
      errorPayload?.message || 'Authentication failed',
      errorPayload?.code || 'AUTH_FAILED',
      errorPayload
    );
  }
}

/**
 * 把服务端 AuthResponse 的错误载荷归一成一短句。
 * 保留真因才能区分“令牌过期”与“会话已销”——上层须要知道是否该停止重连，
 * 运维也需要从界面上一眼看出原因。
 */
function authRejectMessage(errorPayload) {
  const text = typeof errorPayload === 'string'
    ? errorPayload
    : (errorPayload?.message || errorPayload?.code || '');
  return text || 'authentication rejected';
}

// ─── Pending Request Tracker ──────────────────────────────────────────────────

/**
 * Lock-free pending map using native Map for O(1) insert/delete/lookup.
 * Each entry holds { resolve, reject, timer } for timeout management.
 */
class PendingMap {
  #map = new Map();

  get size() { return this.#map.size; }

  /**
   * Register a pending request. Returns a Promise that resolves/rejects
   * when the response arrives or times out.
   */
  register(id, timeoutMs) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#map.delete(id);
        reject(ClientError.timeout());
      }, timeoutMs);
      // Unref timer in Node.js so it doesn't keep the process alive
      if (timer.unref) timer.unref();
      this.#map.set(id, { resolve, reject, timer });
    });
  }

  /** Resolve a pending request with a value. */
  resolve(id, value) {
    const entry = this.#map.get(id);
    if (entry) {
      clearTimeout(entry.timer);
      this.#map.delete(id);
      entry.resolve(value);
      return true;
    }
    return false;
  }

  /** Reject a pending request with an error. */
  reject(id, error) {
    const entry = this.#map.get(id);
    if (entry) {
      clearTimeout(entry.timer);
      this.#map.delete(id);
      entry.reject(error);
      return true;
    }
    return false;
  }

  /** Drain all pending requests with an error (used on disconnect). */
  drainAll(error) {
    for (const [id, entry] of this.#map) {
      clearTimeout(entry.timer);
      entry.reject(error);
    }
    this.#map.clear();
  }
}

// ─── WscallClientConfig ───────────────────────────────────────────────────────

/**
 * Configuration for establishing a WscallClient connection.
 *
 * Bundles all user-tunable connection parameters into a single value object.
 * Use the static factory methods for common presets, or construct manually
 * with the builder-style `with*` methods.
 *
 * @example
 * ```js
 * // ECDH dynamic key agreement (recommended default)
 * const config = WscallClientConfig.ecdh();
 *
 * // Pre-shared ChaCha20 key
 * const config = WscallClientConfig.pskChaCha20(key);
 *
 * // Plaintext (development only)
 * const config = WscallClientConfig.plaintext();
 *
 * const client = await WscallClient.connect('ws://127.0.0.1:9001/socket', config);
 * ```
 */
export class WscallClientConfig {
  /** @type {Uint8Array|null} 32-byte ChaCha20-Poly1305 pre-shared key */
  chacha20Key = null;
  /** @type {Uint8Array|null} 32-byte AES-256-GCM pre-shared key */
  aes256Key = null;
  /** @type {boolean} Use ECDH dynamic key agreement */
  useEcdh = true;
  /** @type {boolean} Auto reconnect on unexpected disconnect */
  autoReconnect = true;
  /** @type {number} Default request timeout (ms). Long-running workloads
   * (large file transfers, heavy computation, big database queries) routinely
   * exceed the 10s default; raise this or pass a per-call `options.timeout`. */
  timeout = DEFAULT_TIMEOUT_MS;
  /** @type {number} Keep-alive ping interval (ms). Must stay well below
   * `idleTimeoutMs` and the server's idle timeout. Only applied when the
   * runtime WebSocket can send control-frame pings (Node's `ws`); browsers
   * expose neither `ping()` nor `pong` events, so both timers are skipped
   * there — see the class internals. */
  heartbeatIntervalMs = HEARTBEAT_INTERVAL_MS;
  /** @type {number} Drop the connection when no inbound frame arrives within
   * this window (ms). Inbound idle detection needs pong to refresh the timer,
   * so it only runs where control-frame ping is available (Node's `ws`). */
  idleTimeoutMs = IDLE_TIMEOUT_MS;
  /** @type {number} Reconnect exponential backoff base delay (ms) */
  reconnectBaseDelayMs = RECONNECT_BASE_DELAY_MS;
  /** @type {number} Reconnect exponential backoff upper bound (ms) */
  reconnectMaxDelayMs = RECONNECT_MAX_DELAY_MS;
  /** @type {number} Auth handshake (AuthRequest -> AuthResponse) timeout (ms) */
  authTimeoutMs = AUTH_TIMEOUT_MS;
  /** @type {object} Default metadata sent with requests */
  metadata = {};
  /** @type {string[]} Failover server URLs tried when the primary is unreachable */
  failoverUrls = [];
  /** @type {string|null} Credential (e.g. token) submitted during the auth
   * handshake. Leave null when the server does not require authentication. */
  credential = null;

  /** Creates a config with the recommended secure defaults (ECDH + ChaCha20 + auto-reconnect). */
  static default() {
    return new WscallClientConfig();
  }

  /** Convenience: ECDH dynamic key agreement (the default). */
  static ecdh() {
    return new WscallClientConfig();
  }

  /** Convenience: plaintext transport with no encryption (development only). */
  static plaintext() {
    const c = new WscallClientConfig();
    c.useEcdh = false;
    return c;
  }

  /** Convenience: pre-shared ChaCha20-Poly1305 key (no ECDH handshake). */
  static pskChaCha20(key) {
    const c = new WscallClientConfig();
    c.chacha20Key = key;
    c.useEcdh = false;
    return c;
  }

  /** Convenience: pre-shared AES-256-GCM key (no ECDH handshake). */
  static pskAes256(key) {
    const c = new WscallClientConfig();
    c.aes256Key = key;
    c.useEcdh = false;
    return c;
  }

  /** Builder: enable or disable ECDH. */
  withUseEcdh(v) { this.useEcdh = v; return this; }
  /** Builder: enable or disable auto-reconnect. */
  withAutoReconnect(v) { this.autoReconnect = v; return this; }
  /** Builder: set default timeout (ms). */
  withTimeout(ms) { this.timeout = ms; return this; }
  /** Builder: set keep-alive ping interval (ms). */
  withHeartbeatInterval(ms) { this.heartbeatIntervalMs = ms; return this; }
  /** Builder: set inbound idle timeout (ms). */
  withIdleTimeout(ms) { this.idleTimeoutMs = ms; return this; }
  /** Builder: set reconnect backoff base delay (ms). */
  withReconnectBaseDelay(ms) { this.reconnectBaseDelayMs = ms; return this; }
  /** Builder: set reconnect backoff upper bound (ms). */
  withReconnectMaxDelay(ms) { this.reconnectMaxDelayMs = ms; return this; }
  /** Builder: set auth handshake timeout (ms). */
  withAuthTimeout(ms) { this.authTimeoutMs = ms; return this; }
  /** Builder: set default metadata. */
  withMetadata(meta) { this.metadata = meta; return this; }
  /** Builder: set a pre-shared ChaCha20 key (disables ECDH). */
  withChaCha20Key(key) { this.chacha20Key = key; this.useEcdh = false; return this; }
  /** Builder: set a pre-shared AES-256 key (disables ECDH). */
  withAes256Key(key) { this.aes256Key = key; this.useEcdh = false; return this; }
  /** Builder: append a single failover URL (can be called multiple times). */
  withFailoverUrl(url) { this.failoverUrls.push(url); return this; }
  /** Builder: set the full failover URL list (replaces any previously added). */
  withFailoverUrls(urls) { this.failoverUrls = [...urls]; return this; }
  /** Builder: set the credential (token) submitted during the auth handshake.
   * Authentication failures surface as AUTH_FAILED errors from `connect`. */
  withCredential(credential) { this.credential = credential; return this; }
}

// ─── WscallClient ─────────────────────────────────────────────────────────────

export class WscallClient {
  /** @type {string[]} All candidate server URLs: [primary, ...failover] */
  #urls;
  /** @type {number} Index of the last successfully connected URL */
  #lastUrlIdx = 0;
  #codec;
  #defaultEncryption;
  #autoReconnect;
  #defaultTimeout;
  #heartbeatIntervalMs;
  #idleTimeoutMs;
  #reconnectBaseDelayMs;
  #reconnectMaxDelayMs;
  #authTimeoutMs;
  #metadata;
  #useEcdh = false;
  /** @type {string|null} Credential submitted during the auth handshake */
  #credential = null;

  // Connection state
  #ws = null;
  #connected = false;
  #shutdown = false;
  #generation = 0;
  #reconnectAttempt = 0;
  #reconnectTimer = null;
  /**
   * 服务端在认证握手上明确拒绝过本连接的凭证，值为服务端给出的拒绝原因
   * （falsy 表示未被拒绝）。
   * 凭证不会自己变合法，继续重连只会把服务端刷成一堆失败握手（之前
   * 重连调度被重复注册，配合认证失败会指数级放大成日志风暴），因此
   * 置位后自动重连停止，直到调用方显式 connect() 或重建客户端。
   * 保留原因文本是为了让断开事件能告诉上层“令牌已过期”而不是只剩
   * 一句毫无信息量的 connection closed。
   */
  #authRejected = false;
  #heartbeatTimer = null;
  #idleTimer = null;

  // Correlation
  #pendingApi = new PendingMap();
  #pendingEvent = new PendingMap();
  #nextRequestId = 0;
  #nextEventId = 0;

  // Handlers
  #eventHandlers = new Map();      // name -> [handler, ...]
  #connectedHandlers = [];
  #disconnectedHandlers = [];

  // Write queue for batching sends
  #sendQueue = [];
  #flushScheduled = false;

  /**
   * @param {object} options
   * @param {string} options.url - Primary WebSocket URL (ws:// or wss://)
   * @param {string[]} [options.failoverUrls] - Backup URLs for failover
   * @param {Uint8Array} [options.chacha20Key] - 32-byte ChaCha20-Poly1305 key
   * @param {Uint8Array} [options.aes256Key] - 32-byte AES-256-GCM key
   * @param {boolean} [options.useEcdh=false] - Use ECDH dynamic key agreement
   * @param {boolean} [options.autoReconnect=true] - Auto reconnect on disconnect
   * @param {number} [options.timeout=10000] - Default request timeout (ms)
   * @param {number} [options.heartbeatIntervalMs=15000] - Keep-alive ping interval (ms)
   * @param {number} [options.idleTimeoutMs=45000] - Inbound idle timeout (ms);
   *   both are no-ops in browsers, where control-frame ping is unavailable
   * @param {number} [options.reconnectBaseDelayMs=3000] - Reconnect backoff base delay (ms)
   * @param {number} [options.reconnectMaxDelayMs=30000] - Reconnect backoff upper bound (ms)
   * @param {number} [options.authTimeoutMs=10000] - Auth handshake timeout (ms)
   * @param {object} [options.metadata] - Default metadata sent with requests
   * @param {string} [options.credential] - Credential for the auth handshake
   */
  constructor(options = {}) {
    const {
      url,
      failoverUrls = [],
      chacha20Key,
      aes256Key,
      useEcdh = false,
      autoReconnect = true,
      timeout = DEFAULT_TIMEOUT_MS,
      heartbeatIntervalMs = HEARTBEAT_INTERVAL_MS,
      idleTimeoutMs = IDLE_TIMEOUT_MS,
      reconnectBaseDelayMs = RECONNECT_BASE_DELAY_MS,
      reconnectMaxDelayMs = RECONNECT_MAX_DELAY_MS,
      authTimeoutMs = AUTH_TIMEOUT_MS,
      metadata = {},
      credential = null,
    } = options;

    if (!url) throw new Error('url is required');

    // Normalize timing knobs: non-finite values fall back to the defaults,
    // non-positive values are clamped to 1ms so timers fire and reconnect
    // backoff never degenerates into a busy loop.
    const positiveMs = (v, fallback) =>
      Number.isFinite(v) ? Math.max(1, v) : fallback;

    this.#urls = [url, ...failoverUrls];
    this.#autoReconnect = autoReconnect;
    this.#defaultTimeout = positiveMs(timeout, DEFAULT_TIMEOUT_MS);
    this.#heartbeatIntervalMs = positiveMs(heartbeatIntervalMs, HEARTBEAT_INTERVAL_MS);
    this.#idleTimeoutMs = positiveMs(idleTimeoutMs, IDLE_TIMEOUT_MS);
    this.#reconnectBaseDelayMs = positiveMs(reconnectBaseDelayMs, RECONNECT_BASE_DELAY_MS);
    this.#reconnectMaxDelayMs = positiveMs(reconnectMaxDelayMs, RECONNECT_MAX_DELAY_MS);
    this.#authTimeoutMs = positiveMs(authTimeoutMs, AUTH_TIMEOUT_MS);
    this.#metadata = metadata;
    this.#useEcdh = useEcdh;
    this.#credential = credential;

    this.#codec = new FrameCodec();
    if (useEcdh) {
      // Codec will be configured with the session key after the handshake.
      this.#defaultEncryption = EncryptionKind.ChaCha20;
    } else if (chacha20Key) {
      this.#codec.withChaCha20Key(chacha20Key);
      this.#defaultEncryption = EncryptionKind.ChaCha20;
    } else if (aes256Key) {
      this.#codec.withAes256Key(aes256Key);
      this.#defaultEncryption = EncryptionKind.Aes256;
    } else {
      this.#defaultEncryption = EncryptionKind.None;
    }
  }

  // ─── Static Connectors ──────────────────────────────────────────────────────

  /**
   * Connect to a WSCALL server with the given configuration.
   *
   * This is the unified entry point. Pass a {@link WscallClientConfig} for
   * full control, or a plain options object for backward compatibility.
   *
   * @param {string} url - WebSocket URL (ws:// or wss://)
   * @param {WscallClientConfig|object} [config] - Connection configuration
   * @returns {Promise<WscallClient>}
   */
  static async connect(url, config = {}) {
    let options;
    if (config instanceof WscallClientConfig) {
      options = {
        url,
        failoverUrls: config.failoverUrls,
        chacha20Key: config.chacha20Key,
        aes256Key: config.aes256Key,
        useEcdh: config.useEcdh,
        autoReconnect: config.autoReconnect,
        timeout: config.timeout,
        heartbeatIntervalMs: config.heartbeatIntervalMs,
        idleTimeoutMs: config.idleTimeoutMs,
        reconnectBaseDelayMs: config.reconnectBaseDelayMs,
        reconnectMaxDelayMs: config.reconnectMaxDelayMs,
        authTimeoutMs: config.authTimeoutMs,
        metadata: config.metadata,
        credential: config.credential,
      };
    } else {
      options = { url, ...config };
    }
    const client = new WscallClient(options);
    try {
      await client.connect();
    } catch (err) {
      // 首次连接失败时调用方拿不到 client（promise 直接 reject），也就无法
      // close 掉它内部已经排好的重连链。不收尾就会留下谁也停不下来的
      // 重连僵尸，它会一直制造握手。把“要不要继续重试”的决定权交回
      // 调用方：需要后台重试的场景请自己 new WscallClient() 再 connect()。
      client.close();
      throw err;
    }
    return client;
  }

  /**
   * Connect with ChaCha20-Poly1305 encryption.
   * @deprecated Use WscallClient.connect(url, WscallClientConfig.pskChaCha20(key))
   */
  static async connectWithChaCha20(url, key, options = {}) {
    return WscallClient.connect(url, WscallClientConfig.pskChaCha20(key).withMetadata(options.metadata || {}));
  }

  /**
   * Connect with AES-256-GCM encryption.
   * @deprecated Use WscallClient.connect(url, WscallClientConfig.pskAes256(key))
   */
  static async connectWithAes256(url, key, options = {}) {
    return WscallClient.connect(url, WscallClientConfig.pskAes256(key).withMetadata(options.metadata || {}));
  }

  /**
   * Connect using ECDH dynamic key agreement (no pre-shared key needed).
   * @deprecated Use WscallClient.connect(url, WscallClientConfig.ecdh())
   */
  static async connectWithEcdh(url, options = {}) {
    return WscallClient.connect(url, WscallClientConfig.ecdh().withMetadata(options.metadata || {}));
  }

  // ─── Connection Management ──────────────────────────────────────────────────

  /** Establish the WebSocket connection. Resolves when connected. */
  connect() {
    if (this.#connected) return Promise.resolve();
    this.#shutdown = false;
    // 调用方主动重连意味着凭证可能已经更新（例如页面重新登录），
    // 因此清掉上一次认证拒绝留下的终止标记。
    this.#authRejected = false;
    return this.#establishConnection();
  }

  /** Gracefully close the connection. */
  close() {
    this.#shutdown = true;
    this.#clearTimers();
    if (this.#reconnectTimer) {
      clearTimeout(this.#reconnectTimer);
      this.#reconnectTimer = null;
    }
    if (this.#ws) {
      try { this.#ws.close(1000, 'client close'); } catch { /* ignore */ }
      this.#ws = null;
    }
    this.#handleDisconnect('client closed', false);
  }

  /** Whether the client is currently connected. */
  get isConnected() { return this.#connected; }

  /** The URL of the last successfully connected server. */
  get #currentUrl() { return this.#urls[this.#lastUrlIdx]; }

  // ─── Event Registration ─────────────────────────────────────────────────────

  /**
   * Register an event handler. Multiple handlers per event name are supported.
   * Handler receives an EventMessage and should return a receipt object.
   * @param {string} name - Event name
   * @param {(event: EventMessage) => object|Promise<object>} handler
   */
  onEvent(name, handler) {
    if (!this.#eventHandlers.has(name)) {
      this.#eventHandlers.set(name, []);
    }
    this.#eventHandlers.get(name).push(handler);
    return this;
  }

  /** Remove an event handler. */
  offEvent(name, handler) {
    const handlers = this.#eventHandlers.get(name);
    if (handlers) {
      const idx = handlers.indexOf(handler);
      if (idx !== -1) handlers.splice(idx, 1);
      if (handlers.length === 0) this.#eventHandlers.delete(name);
    }
    return this;
  }

  /** Register a connected lifecycle handler. */
  onConnected(handler) {
    this.#connectedHandlers.push(handler);
    // If already connected, fire immediately
    if (this.#connected) {
      handler({ url: this.#currentUrl });
    }
    return this;
  }

  /** Register a disconnected lifecycle handler. */
  onDisconnected(handler) {
    this.#disconnectedHandlers.push(handler);
    return this;
  }

  // ─── RPC Calls ──────────────────────────────────────────────────────────────

  /**
   * Make an API call (request/response).
   * @param {string} route - API route name
   * @param {object} [params={}] - Request parameters
   * @param {Array} [attachments=[]] - File attachments
   * @param {object} [options] - Per-call options
   * @param {number} [options.timeout] - Override default timeout (ms)
   * @param {object} [options.metadata] - Override default metadata
   * @returns {Promise<object>} Response data
   */
  async call(route, params = {}, attachments = [], options = {}) {
    if (!this.#connected) throw ClientError.disconnected();

    const requestId = ++this.#nextRequestId;
    const timeout = options.timeout ?? this.#defaultTimeout;
    const metadata = options.metadata ?? this.#metadata;

    const body = buildApiRequest(requestId, route, params, attachments, metadata);
    const promise = this.#pendingApi.register(requestId, timeout);

    try {
      await this.#sendPacket(body);
    } catch (err) {
      this.#pendingApi.reject(requestId, ClientError.disconnected());
      throw err;
    }

    return promise;
  }

  /**
   * Send an event and wait for ACK.
   * @param {string} name - Event name
   * @param {object} [data={}] - Event data
   * @param {Array} [attachments=[]] - File attachments
   * @param {object} [options] - Per-call options
   * @returns {Promise<object>} ACK receipt
   */
  async sendEvent(name, data = {}, attachments = [], options = {}) {
    if (!this.#connected) throw ClientError.disconnected();

    const eventId = ++this.#nextEventId;
    const timeout = options.timeout ?? this.#defaultTimeout;
    const metadata = options.metadata ?? this.#metadata;

    const body = buildEventEmit(eventId, name, data, attachments, metadata, true);
    const promise = this.#pendingEvent.register(eventId, timeout);

    try {
      await this.#sendPacket(body);
    } catch (err) {
      this.#pendingEvent.reject(eventId, ClientError.disconnected());
      throw err;
    }

    return promise;
  }

  // ─── Internal: Connection ───────────────────────────────────────────────────

  async #establishConnection() {
    const generation = ++this.#generation;
    const WebSocketImpl = typeof WebSocket !== 'undefined' ? WebSocket : (await import('ws')).default;

    return new Promise((resolve, reject) => {
      // Failover: iterate through candidate URLs starting from the last
      // successful index (sticky failover).
      const start = this.#lastUrlIdx;
      const count = this.#urls.length;
      let offset = 0;
      let lastError = null;

      const tryNext = () => {
        if (this.#generation !== generation || this.#shutdown) {
          reject(new ClientError('Connection cancelled', 'CANCELLED'));
          return;
        }
        if (offset >= count) {
          reject(lastError || new ClientError('All server URLs unreachable', 'ALL_UNREACHABLE'));
          return;
        }

        const idx = (start + offset) % count;
        offset++;
        const ws = new WebSocketImpl(this.#urls[idx]);
        ws.binaryType = 'arraybuffer';

        const onFail = (err) => {
          ws.removeEventListener?.('open', onOpen);
          ws.removeEventListener?.('error', onFail);
          ws.onopen = null;
          ws.onerror = null;
          lastError = new ClientError(
            `${this.#urls[idx]}: ${err?.message || 'connection failed'}`,
            'CONNECTION_FAILED'
          );
          tryNext();
        };

        const onOpen = () => {
          ws.removeEventListener?.('open', onOpen);
          ws.removeEventListener?.('error', onFail);
          ws.onopen = null;
          ws.onerror = null;
          this.#lastUrlIdx = idx;
          this.#setupConnection(ws, generation, resolve, reject);
        };

        ws.addEventListener ? ws.addEventListener('open', onOpen) : (ws.onopen = onOpen);
        ws.addEventListener ? ws.addEventListener('error', onFail) : (ws.onerror = onFail);
      };

      tryNext();
    });
  }

  /**
   * Set up message/close/heartbeat handlers on an already-open WebSocket.
   * Handles the optional ECDH handshake before marking the connection ready.
   */
  #setupConnection(ws, generation, resolve, reject) {
    this.#ws = ws;

      // ECDH handshake state
      let handshakePending = this.#useEcdh;
      let handshakePrivateKey = null;
      // Messages that arrive while the ECDH derivation is in-flight are
      // buffered here and replayed once the session key is ready.
      let handshakeBuffer = [];

      // Auth handshake state (optional, only when a credential is configured).
      let authPending = false;
      let authTimer = null;

      const completeConnection = () => {
        this.#connected = true;
        this.#reconnectAttempt = 0;
        // 连上就说明当前凭证可用，之前若有拒绝记录应当失效。
        this.#authRejected = false;
        this.#startHeartbeat();
        this.#resetIdleTimer();
        this.#emitConnected();
        resolve();
        // Replay any messages that arrived during the async derivation.
        if (handshakeBuffer.length > 0) {
          const buffered = handshakeBuffer;
          handshakeBuffer = [];
          for (const msg of buffered) {
            this.#resetIdleTimer();
            this.#handleInbound(msg);
          }
        }
      };

      // Auth phase: if a credential is configured, send an AuthRequest frame
      // (encrypted with the session key in ECDH mode) and wait for the
      // AuthResponse before marking the connection ready.
      const startAuthOrComplete = () => {
        if (!this.#credential) {
          completeConnection();
          return;
        }
        authPending = true;
        authTimer = setTimeout(() => {
          if (!authPending) return;
          authPending = false;
          reject(new ClientError('Auth handshake timed out', 'AUTH_TIMEOUT'));
          try { ws.close(); } catch { /* ignore */ }
        }, this.#authTimeoutMs);
        if (authTimer.unref) authTimer.unref();
        this.#codec
          .encode(buildAuthRequest(this.#credential))
          .then((frame) => ws.send(frame))
          .catch((err) => {
            authPending = false;
            clearTimeout(authTimer);
            reject(new ClientError(`Failed to send auth frame: ${err.message}`, 'AUTH_ERROR'));
          });
      };

      const onOpenAsync = async () => {
        if (this.#generation !== generation) return;

        if (this.#useEcdh) {
          // Generate X25519 keypair and send the client's public key.
          try {
            const { privateKey, publicKey } = await generateEcdhKeypair();
            handshakePrivateKey = privateKey;
            ws.send(publicKey);
            // The server's public key will arrive as the first binary message.
            // handshakePending stays true; onMessage will complete the handshake.
          } catch (err) {
            reject(new ClientError(`ECDH keypair generation failed: ${err.message}`, 'ECDH_ERROR'));
          }
        } else {
          startAuthOrComplete();
        }
      };

      // The socket is already open (failover loop resolved on 'open'),
      // so kick off the handshake / completion immediately.
      onOpenAsync();

      const onClose = (event) => {
        // Clean up all listeners on close
        ws.removeEventListener?.('close', onClose);
        ws.removeEventListener?.('message', onMessage);
        ws.removeEventListener?.('pong', onPong);
        ws.onclose = null;
        ws.onmessage = null;
        if (this.#generation !== generation) return;
        const wasConnected = this.#connected;
        this.#handleDisconnect(
          event?.reason || 'connection closed',
          true
        );
        if (!wasConnected) {
          reject(ClientError.connectionClosed(event?.reason || 'connection refused'));
        }
      };

      const onMessage = (event) => {
        if (this.#generation !== generation) return;
        // ws library: event may be the data directly or a MessageEvent-like object
        const data = event?.data !== undefined ? event.data : event;

        if (handshakePending === true) {
          // The first 32-byte binary message is the server's X25519 public key.
          // Start the async session key derivation. Any messages that arrive
          // while the derivation is in-flight are buffered for replay.
          const raw = new Uint8Array(data);
          try {
            const serverPublic = parsePeerPublic(raw);
            handshakePending = 'deriving';
            deriveEcdhSessionKey(handshakePrivateKey, serverPublic)
              .then((sessionKey) => {
                this.#codec = new FrameCodec();
                this.#codec.withChaCha20Key(sessionKey);
                this.#defaultEncryption = EncryptionKind.ChaCha20;
                handshakePending = false;
                startAuthOrComplete();
              })
              .catch((err) => {
                reject(new ClientError(
                  `ECDH session key derivation failed: ${err.message}`,
                  'ECDH_ERROR'
                ));
              });
          } catch (err) {
            reject(new ClientError(`ECDH handshake failed: ${err.message}`, 'ECDH_ERROR'));
          }
          return;
        }

        if (handshakePending === 'deriving') {
          handshakeBuffer.push(data);
          return;
        }

        if (authPending) {
          // Expect an AuthResponse frame; any other frame is buffered and
          // replayed after the auth handshake completes.
          this.#codec
            .decode(data)
            .then(({ body }) => {
              if (!authPending) return;
              if (body.k !== K_AUTH_RESPONSE) {
                handshakeBuffer.push(data);
                return;
              }
              authPending = false;
              clearTimeout(authTimer);
              if (body.o) {
                completeConnection();
              } else {
                // 服务端明确回绝凭证：终止自动重连，先置标记再关 socket，
                // 这样紧随其后的 onClose → #handleDisconnect 能看到它。
                this.#authRejected = authRejectMessage(body.er);
                reject(ClientError.authFailed(body.er));
                try { ws.close(); } catch { /* ignore */ }
              }
            })
            .catch((err) => {
              if (!authPending) return;
              authPending = false;
              clearTimeout(authTimer);
              reject(new ClientError(`Auth handshake failed: ${err.message}`, 'AUTH_ERROR'));
            });
          return;
        }

        this.#resetIdleTimer();
        this.#handleInbound(data);
      };

      const onPong = () => {
        this.#resetIdleTimer();
      };

      // Support both addEventListener (browser) and on* (Node ws)
      if (ws.addEventListener) {
        ws.addEventListener('close', onClose);
        ws.addEventListener('message', onMessage);
        ws.addEventListener('pong', onPong);
      } else {
        ws.onclose = onClose;
        ws.onmessage = onMessage;
        ws.onpong = onPong;
      }
  }

  #handleDisconnect(reason, willReconnect) {
    if (!this.#connected && !this.#ws) return;

    // 客户端自己判死（idle）时 socket 还是 OPEN 的：#ws 一置 null 就再没人去关它，
    // 旧连接会一直挂着（本端不会发现对端已死），而 client 已经指向新连接。
    const stale = this.#ws;
    this.#connected = false;
    this.#ws = null;
    this.#clearTimers();
    // 已关的 socket（onClose 路径）重复 close 是 no-op，不用分支判断。
    if (stale) {
      try { stale.close(); } catch { /* already gone */ }
    }

    // Drain pending requests
    const error = ClientError.connectionClosed(reason);
    this.#pendingApi.drainAll(error);
    this.#pendingEvent.drainAll(error);

    // Notify disconnect handlers
    // 认证被拒绝时不再重连：凭证问题靠重试解决不了，交给上层重新登录。
    const shouldReconnect =
      willReconnect && !this.#shutdown && this.#autoReconnect && !this.#authRejected;
    const event = {
      url: this.#currentUrl,
      reason,
      willReconnect: shouldReconnect,
      // 终止原因单独透出，页面据此提示“登录已失效”而不是“网络抖动”。
      terminal: Boolean(this.#authRejected),
      // 仅 terminal 为真时有值：服务端 AuthResponse 里的拒绝原因。
      authMessage: this.#authRejected || null,
      retryAfter: shouldReconnect ? this.#reconnectDelay(1) : null,
    };
    for (const handler of this.#disconnectedHandlers) {
      try { handler(event); } catch { /* ignore handler errors */ }
    }

    // Schedule reconnect
    if (shouldReconnect) {
      this.#scheduleReconnect();
    }
  }

  #scheduleReconnect() {
    // 单一调度源：连接失败可能同时从 onClose（走 #handleDisconnect）和
    // #establishConnection() 的 reject 两条路径到达这里。早先没有这层守卫，
    // 一次失败会排下两个定时器，重试链每轮翻倍，几分钟内就能把服务端
    // 刷成成百上千次失败握手。已有待触发的定时器时直接返回。
    if (this.#reconnectTimer) return;
    if (this.#shutdown || !this.#autoReconnect || this.#authRejected) return;

    this.#reconnectAttempt++;
    const delay = this.#reconnectDelay(this.#reconnectAttempt) + this.#reconnectJitter();

    this.#reconnectTimer = setTimeout(async () => {
      this.#reconnectTimer = null;
      if (this.#shutdown) return;
      try {
        await this.#establishConnection();
      } catch {
        // 失败通常已经由 onClose → #handleDisconnect 排好下一次重连；
        // 这里兜的是“连 socket 都没建立起来”（所有 URL 都不可达）那类
        // 不会触发 close 事件的分支。#scheduleReconnect 自带幂等守卫。
        this.#scheduleReconnect();
      }
    }, delay);

    // Unref in Node.js
    if (this.#reconnectTimer.unref) this.#reconnectTimer.unref();
  }

  #reconnectDelay(attempt) {
    const exp = Math.min(Math.max(attempt, 1) - 1, 6);
    return Math.min(
      this.#reconnectBaseDelayMs * (1 << exp),
      this.#reconnectMaxDelayMs,
    );
  }

  #reconnectJitter() {
    return Math.random() * (this.#reconnectBaseDelayMs / 2);
  }

  // ─── Internal: Heartbeat & Idle ─────────────────────────────────────────────

  /**
   * 当前运行环境的 WebSocket 能不能发控制帧 ping。
   *
   * Node 的 `ws` 能；浏览器原生 `WebSocket` 不能——规范既没提供 `ping()`，
   * 也不派发 `pong` 事件（控制帧由内核自动应答，JS 层看不到）。下面两处
   * 计时器都必须先问过这个判断，否则就是“拿一个发不出去的心跳当保活手段”。
   */
  #canPingControlFrame() {
    return typeof this.#ws?.ping === 'function';
  }

  #startHeartbeat() {
    this.#clearTimers();
    if (!this.#canPingControlFrame()) {
      // 浏览器：没有可用的保活手段，也就不起心跳定时器（同时也不起
      // idle 计时，见 #resetIdleTimer）。服务端自己的心跳仍会到达。
      return;
    }
    this.#heartbeatTimer = setInterval(() => {
      if (!this.#connected || !this.#ws) return;
      try {
        this.#ws.ping(); // Node.js ws
      } catch { /* connection may have closed */ }
    }, this.#heartbeatIntervalMs);

    if (this.#heartbeatTimer.unref) this.#heartbeatTimer.unref();
  }

  #resetIdleTimer() {
    // “静默足够久就判死”只在能发控制帧、能收到 pong 的环境里成立。浏览器里
    // 这个计时器只会被入站业务帧刷新（服务端发的 WS ping 不会变成 message 事件），
    // 于是任何比 idleTimeoutMs 更长的业务静默期都会被误判成死连接：聊天页表现为
    // “每 45 秒（标签页在后台时被 timer 节流成 1~3 分钟）自己断开重连一次”。
    // 浏览器里连接的死活交给 close/error 事件、call() 的请求超时，以及服务端的
    // idle 判定（服务端写 ping 失败或长时间读不到东西会主动关连接，客户端随后
    // 收到 close 并走重连）。
    if (!this.#canPingControlFrame()) return;

    if (this.#idleTimer) clearTimeout(this.#idleTimer);
    this.#idleTimer = setTimeout(() => {
      if (!this.#connected) return;
      // 先用 4000 这个自定义码关掉，让对端和抓包都能看出是“客户端判死”；
      // #handleDisconnect 里那道兜底 close 是幂等的。
      const dying = this.#ws;
      if (dying) {
        try { dying.close(4000, 'idle timeout'); } catch { /* ignore */ }
      }
      this.#handleDisconnect('idle timeout', true);
    }, this.#idleTimeoutMs);

    if (this.#idleTimer.unref) this.#idleTimer.unref();
  }

  #clearTimers() {
    if (this.#heartbeatTimer) { clearInterval(this.#heartbeatTimer); this.#heartbeatTimer = null; }
    if (this.#idleTimer) { clearTimeout(this.#idleTimer); this.#idleTimer = null; }
  }

  // ─── Internal: Send ─────────────────────────────────────────────────────────

  async #sendPacket(body) {
    if (!this.#ws || !this.#connected) throw ClientError.disconnected();
    const frame = await this.#codec.encode(body);
    this.#ws.send(frame);
  }

  // ─── Internal: Inbound Processing ──────────────────────────────────────────

  async #handleInbound(data) {
    let packet;
    try {
      packet = await this.#codec.decode(data);
    } catch (err) {
      console.warn('[wscall] Failed to decode inbound frame:', err.message);
      return;
    }

    const { body } = packet;
    const k = body.k;

    switch (k) {
      case K_API_RESPONSE:
        this.#handleApiResponse(body);
        break;
      case K_EVENT_EMIT:
        await this.#handleEventEmit(body);
        break;
      case K_EVENT_ACK:
        this.#handleEventAck(body);
        break;
      default:
        // Ignore unknown packet types (e.g., ApiRequest from server)
        break;
    }
  }

  #handleApiResponse(body) {
    const { i: requestId, o: ok, d: data, er: error } = body;
    if (ok) {
      this.#pendingApi.resolve(requestId, data);
    } else {
      this.#pendingApi.reject(requestId, ClientError.remote(error));
    }
  }

  #handleEventAck(body) {
    const { i: eventId, o: ok, rc: receipt, er: error } = body;
    if (ok) {
      this.#pendingEvent.resolve(eventId, receipt);
    } else {
      this.#pendingEvent.reject(eventId, ClientError.remote(error));
    }
  }

  async #handleEventEmit(body) {
    const { i: eventId, n: name, d: data, a: attachments, m: metadata, e: expectAck } = body;

    const event = {
      eventId,
      name,
      data,
      attachments: attachments || [],
      metadata: metadata || {},
    };

    // Dispatch to all handlers concurrently
    const handlers = this.#eventHandlers.get(name) || [];
    let receipt = { handled: false };

    if (handlers.length > 0) {
      const results = await Promise.allSettled(
        handlers.map(h => h(event))
      );
      // Last successful non-default receipt wins (matches Rust semantics)
      for (const result of results) {
        if (result.status === 'fulfilled' && result.value != null) {
          receipt = result.value;
        }
      }
    }

    // Send ACK if expected
    if (expectAck) {
      const ackBody = buildEventAck(eventId, true, receipt);
      try {
        await this.#sendPacket(ackBody);
      } catch { /* best-effort ACK */ }
    }
  }

  // ─── Internal: Lifecycle Events ─────────────────────────────────────────────

  #emitConnected() {
    const event = { url: this.#currentUrl };
    for (const handler of this.#connectedHandlers) {
      try { handler(event); } catch { /* ignore handler errors */ }
    }
  }
}
