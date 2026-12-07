import assert from 'node:assert/strict';
import { EventEmitter, once as eventOnce } from 'node:events';
import { connect as connectHttp2 } from 'node:http2';
import { once } from 'node:events';
import test from 'node:test';
import HTTP from '../../http/src/index.js';
import { WebSocket } from '../../socket/src/core/index.js';
import { SocketServer } from '../../socket/src/server.js';
import { createSelfSignedCert } from '../../tls/src/index.js';
import TCP from '../src/index.js';

test('TCP TLS pass-through preserves HTTP/2 file authority and response handling', { timeout: 10000 }, async t => {
    const { cert, key } = await createSelfSignedCert('localhost');
    let requestHost;
    const server = new EventEmitter();
    Object.assign(server, {
        id: 'tcp-http2-integration',
        workerId: 0,
        state: { isProxy: false },
        config: {
            prompt() {},
            get: name => name === 'ports' ? { http: 8080, https: 0 } : undefined,
            query: async () => ({})
        },
        tls: { createHttpsOptions: () => ({ cert, key }) },
        usage: { send() {} },
        db: { execute: async () => ({}) },
        files: {
            async send(request, response) {
                requestHost = request.headers.host;
                response.setHeader('Connection', 'keep-alive');
                response.setHeader('Transfer-Encoding', 'chunked');
                response.writeHead(200, { 'Content-Type': 'text/plain', Upgrade: 'websocket' });
                response.end(`file for ${requestHost}`);
            }
        }
    });
    server.tcp = await TCP.init(server);
    server.http = await HTTP.init(server);
    const socketServer = new SocketServer(server);
    const publicListener = server.tcp[0];
    publicListener.listen(0, '127.0.0.1');
    await once(publicListener, 'listening');

    const session = connectHttp2(`https://localhost:${publicListener.address().port}`, { rejectUnauthorized: false });
    t.after(async () => {
        for (const socket of socketServer.sockets.values()) socket.terminate();
        socketServer.close();
        session.destroy();
        if (publicListener.listening) await new Promise(resolve => publicListener.close(resolve));
    });
    await once(session, 'remoteSettings');
    const request = session.request({ ':path': '/asset' });
    const response = once(request, 'response');
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    const [headers] = await response;
    await once(request, 'end');

    assert.equal(requestHost, `localhost:${publicListener.address().port}`);
    assert.equal(headers[':status'], 200);
    assert.equal(headers.connection, undefined);
    assert.equal(headers['transfer-encoding'], undefined);
    assert.equal(headers.upgrade, undefined);
    assert.equal(Buffer.concat(chunks).toString(), `file for ${requestHost}`);

    const organizationId = `tcp-h2-ws-${Date.now()}`;
    const protocol = encodeURIComponent(JSON.stringify({ socketId: 'tcp-h2-client', clientId: 'tcp-h2-client' }));
    const ws = new WebSocket(`wss://localhost:${publicListener.address().port}/${organizationId}`, protocol, {
        rejectUnauthorized: false
    });
    await eventOnce(ws, 'open');
    const [connectMessage, isBinary] = await eventOnce(ws, 'message');
    const envelope = ws.receiveEnvelope(connectMessage, isBinary);
    assert.equal(envelope.value.execute, 'connect');
    ws.releaseEnvelope(envelope);
    assert.equal(socketServer.sockets.get('tcp-h2-client')?.organizationId, organizationId);

    const wsClosed = eventOnce(ws, 'close');
    ws.close();
    await wsClosed;
});
