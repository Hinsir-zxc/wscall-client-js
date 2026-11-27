/**
 * wscall-client - High-performance JavaScript client SDK for the WSCALL framework.
 *
 * @example
 * ```js
 * import { WscallClient, WscallClientConfig, createTextAttachment, attachmentRef } from 'wscall-client';
 *
 * const client = await WscallClient.connect('ws://127.0.0.1:9001/socket', WscallClientConfig.ecdh());
 *
 * // Make an API call
 * const result = await client.call('system.echo', { message: 'hello' });
 *
 * // Listen for server events
 * client.onEvent('chat.message', (event) => {
 *   console.log('New message:', event.data);
 *   return { received: true };
 * });
 *
 * // Send an event
 * const ack = await client.sendEvent('chat.message', { message: 'hi!' });
 *
 * client.close();
 * ```
 */

export { WscallClient, WscallClientConfig, ClientError } from './client.js';
export {
  FrameCodec,
  ProtocolError,
  MessageType,
  EncryptionKind,
  DEFAULT_MAX_FRAME_BYTES,
  K_API_REQUEST,
  K_EVENT_EMIT,
  K_API_RESPONSE,
  K_EVENT_ACK,
  K_AUTH_REQUEST,
  K_AUTH_RESPONSE,
  ECDH_DOMAIN_TAG,
  ECDH_KEY_LEN,
  buildApiRequest,
  buildEventEmit,
  buildEventAck,
  buildAuthRequest,
  createAttachment,
  createTextAttachment,
  createBytesAttachment,
  attachmentRef,
  initCiphers,
  initX25519,
  generateEcdhKeypair,
  parsePeerPublic,
  deriveEcdhSessionKey,
} from './protocol.js';
