import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import Net from 'node:net';
import test from 'node:test';

function reservePort() {
    return new Promise((resolve, reject) => {
        const probe = Net.createServer();
        probe.once('error', reject);
        probe.listen(0, '127.0.0.1', () => {
            const { port } = probe.address();
            probe.close(error => error ? reject(error) : resolve(port));
        });
    });
}

function connect(port, host = '127.0.0.1') {
    return new Promise((resolve, reject) => {
        const socket = Net.connect(port, host);
        socket.once('connect', () => resolve(socket));
        socket.once('error', reject);
    });
}

function readUntil(socket, expected) {
    return new Promise((resolve, reject) => {
        let output = '';
        const onData = chunk => {
            output += chunk.toString();
            if (output.includes(expected)) {
                socket.off('data', onData);
                resolve(output);
            }
        };
        socket.on('data', onData);
        socket.once('error', reject);
    });
}

test('TCP listeners initialize independently of process role and route new proxy connections', async t => {
    const httpPort = await reservePort();
    const httpsPort = await reservePort();
    const originalEnv = {
        HTTP_PORT: process.env.HTTP_PORT,
        HTTPS_PORT: process.env.HTTPS_PORT,
        BIND_IP: process.env.BIND_IP
    };
    process.env.HTTP_PORT = String(httpPort);
    process.env.HTTPS_PORT = String(httpsPort);
    process.env.BIND_IP = '127.0.0.1';
    const { default: TCP } = await import(`../src/index.js?worker-role=${process.pid}-${Date.now()}`);

    const application = () => {
        const target = new EventEmitter();
        const sockets = [];
        target.on('connection', socket => {
            sockets.push(socket);
            socket.write('local-ready');
        });
        return { target, sockets };
    };
    const http = application();
    const https = application();
    const backend = Net.createServer(socket => socket.end('remote-ready'));
    await new Promise((resolve, reject) => {
        backend.once('error', reject);
        backend.listen(httpPort, '127.0.0.2', resolve);
    });

    const server = {
        isPrimary: true,
        isWorker: false,
        id: 'local-node',
        organizationId: 'org-1',
        host: 'server.example',
        ip: '127.0.0.1',
        state: { isProxy: false },
        config: { get: () => ({}), query: async () => ({}) },
        db: { execute: async () => ({ object: [{ uuid: 'remote-node', ip: '127.0.0.2', state: {} }] }) }
    };
    server.tcp = await TCP.init(server);
    t.after(async () => {
        for (const socket of [...http.sockets, ...https.sockets]) socket.destroy();
        if (server.tcp?.http?.listening || server.tcp?.https?.listening) server.tcp.close();
        await new Promise(resolve => backend.close(resolve));
        for (const [key, value] of Object.entries(originalEnv)) {
            if (value === undefined) delete process.env[key];
            else process.env[key] = value;
        }
    });

    assert.equal(server.tcp.http.listening, false, 'TCP setup waits for local HTTP capabilities');
    assert.equal(server.tcp.https.listening, false, 'TCP setup waits for local HTTPS capabilities');
    server.http = http.target;
    server.https = https.target;
    await server.tcp.listen();
    assert.equal(server.tcp.http.listening, true);
    assert.equal(server.tcp.https.listening, true);

    const existingClient = await connect(httpPort);
    const localReady = readUntil(existingClient, 'local-ready');
    await localReady;
    const existingSocket = http.sockets[0];

    server.state.isProxy = true;
    const existingStream = readUntil(existingClient, 'existing-stream');
    existingSocket.write('existing-stream');
    assert.match(await existingStream, /existing-stream/);

    const proxiedClient = await connect(httpPort);
    const remoteReady = readUntil(proxiedClient, 'remote-ready');
    assert.match(await remoteReady, /remote-ready/);

    existingClient.destroy();
    proxiedClient.destroy();
    const closedHttp = once(server.tcp.http, 'close');
    const closedHttps = once(server.tcp.https, 'close');
    server.tcp.close();
    await Promise.all([closedHttp, closedHttps]);
    assert.equal(server.tcp.http.listening, false);
    assert.equal(server.tcp.https.listening, false);

    await Promise.all([server.tcp.listen(), server.tcp.listen()]);
    assert.equal(server.tcp.http.listening, true);
    assert.equal(server.tcp.https.listening, true);
});
