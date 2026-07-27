/**
 * WSCALL JS Client Demo
 *
 * Prerequisites:
 *   1. Start the Rust demo server: cargo run --example demo_server -- --ecdh
 *   2. Run this demo: node demo/demo.js --ecdh
 *
 * Use --ecdh for ECDH dynamic key agreement (no pre-shared key needed).
 * Without --ecdh, falls back to PSK ChaCha20 mode.
 */

import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { WscallClient, WscallClientConfig, initCiphers, createTextAttachment, createBytesAttachment, attachmentRef } from '../src/index.js';

// Initialize ChaCha20-Poly1305 cipher backend (needed for both PSK and ECDH modes)
initCiphers({ chacha20poly1305 });

// Same key as the Rust demo server: [0x42; 32]
const DEMO_KEY = new Uint8Array(32).fill(0x42);

const useEcdh = process.argv.includes('--ecdh');

async function main() {
  const mode = useEcdh ? 'ECDH (dynamic key agreement)' : 'PSK (ChaCha20)';
  console.log(`🚀 Connecting to WSCALL server at ws://127.0.0.1:9001/socket (${mode})...\n`);

  const client = useEcdh
    ? await WscallClient.connect(
        'ws://127.0.0.1:9001/socket',
        WscallClientConfig.ecdh().withMetadata({ client_name: 'js-demo' })
      )
    : await WscallClient.connect(
        'ws://127.0.0.1:9001/socket',
        WscallClientConfig.pskChaCha20(DEMO_KEY).withMetadata({ client_name: 'js-demo' })
      );

  // ─── Lifecycle Hooks ──────────────────────────────────────────────────────────

  client.onConnected(({ url }) => {
    console.log(`✅ Connected: ${url}`);
  });

  client.onDisconnected(({ reason, willReconnect, retryAfter }) => {
    console.log(`❌ Disconnected: ${reason} (willReconnect=${willReconnect}, retryAfter=${retryAfter}ms)`);
  });

  // ─── Event Handlers ───────────────────────────────────────────────────────────

  client.onEvent('chat.message', (event) => {
    console.log(`📨 [chat.message] eventId=${event.eventId} data=${JSON.stringify(event.data)}`);
    return { seen: true, event_id: event.eventId };
  });

  client.onEvent('system.notice', (event) => {
    console.log(`🔔 [system.notice] data=${JSON.stringify(event.data)}`);
    return { received: true };
  });

  // ─── API Calls ────────────────────────────────────────────────────────────────

  console.log('\n── API Calls ──────────────────────────────────────────\n');

  // 1. Simple echo
  const echo = await client.call('system.echo', {
    message: 'Hello from JavaScript client!',
    sample_file: attachmentRef('note-1'),
  }, [
    createTextAttachment('note-1', 'hello.txt', 'text/plain', 'sample attachment from JS client'),
  ]);
  console.log('📡 system.echo response:', JSON.stringify(echo, null, 2));

  // 2. Typed echo
  const typedEcho = await client.call('system.echo.typed', {
    message: 'Typed echo test',
  });
  console.log('\n📡 system.echo.typed response:', JSON.stringify(typedEcho, null, 2));

  // 3. File inspection
  const inspect = await client.call('files.inspect', {
    avatar: attachmentRef('avatar-1'),
  }, [
    createBytesAttachment('avatar-1', 'avatar.bin', 'application/octet-stream', new Uint8Array([1, 2, 3, 4])),
  ]);
  console.log('\n📡 files.inspect response:', JSON.stringify(inspect, null, 2));

  // 4. User registration (validated route)
  const register = await client.call('user.register', {
    display_name: 'JS User',
    username: 'jsUser01',
    email: 'js@example.com',
    age: 25,
    login_count: 0,
  });
  console.log('\n📡 user.register response:', JSON.stringify(register, null, 2));

  // ─── Events ───────────────────────────────────────────────────────────────────

  console.log('\n── Events ─────────────────────────────────────────────\n');

  // Send a chat event (server will broadcast to all connected clients)
  const ack = await client.sendEvent('chat.message', {
    message: 'Hello room from JS!',
  });
  console.log('📤 chat.message ACK:', JSON.stringify(ack, null, 2));

  // Wait a bit for the broadcast to arrive
  await sleep(500);

  // Get chat history
  const history = await client.call('chat.history', {});
  console.log('\n📜 chat.history:', JSON.stringify(history, null, 2));

  // ─── Concurrent Calls (Performance Demo) ──────────────────────────────────────

  console.log('\n── Concurrent Calls (100 parallel requests) ───────────\n');

  const N = 100;
  const start = performance.now();
  const promises = Array.from({ length: N }, (_, i) =>
    client.call('system.echo', { message: `concurrent-${i}` })
  );
  const results = await Promise.all(promises);
  const elapsed = (performance.now() - start).toFixed(2);
  console.log(`⚡ ${N} concurrent calls completed in ${elapsed}ms (${(N / elapsed * 1000).toFixed(0)} req/s)`);
  console.log(`   Sample result: ${JSON.stringify(results[0])}`);

  // ─── Cleanup ──────────────────────────────────────────────────────────────────

  console.log('\n── Done ───────────────────────────────────────────────\n');
  client.close();
  console.log('👋 Connection closed. Demo complete!');
  process.exit(0);
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

main().catch((err) => {
  console.error('Demo failed:', err);
  process.exit(1);
});
