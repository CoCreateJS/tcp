import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import Net from 'node:net';
import test from 'node:test';
import Evaluate from '../../evaluate/src/server.js';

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

test('TCP listeners initialize independently of process role and route new proxy connections', { timeout: 5000 }, async t => {
    const httpPort = await reservePort();
    const httpsPort = await reservePort();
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
    const backend = Net.createServer(socket => {
        socket.write('remote-ready');
        socket.on('data', chunk => socket.write(`echo:${chunk}`));
        socket.on('end', () => socket.end());
    });
    await new Promise((resolve, reject) => {
        backend.once('error', reject);
        backend.listen(httpPort, '::1', resolve);
    });

    const server = Object.assign(new EventEmitter(), {
        isPrimary: true,
        isWorker: true,
        id: 'local-node',
        workerId: 0,
        organizationId: 'org-1',
        host: 'localhost',
        ip: '127.0.0.1',
        localIp: '127.0.0.1',
        state: { isProxy: false },
        config: {
            get: key => key === 'ports' ? { http: httpPort, https: httpsPort } : undefined,
            query: async () => ({})
        },
        db: {
            async getOrganizationId() { return 'org-1'; },
            async execute(request) { return request.filter?.query?.uuid
                ? { object: [{ uuid: 'local-node', workerId: 0, state: { isProxy: false } }] }
                : { object: server.state.isProxy
                    ? [
                        { uuid: 'offline-node', host: 'does-not-exist.invalid', state: { isProxy: false } },
                        { uuid: 'remote-node', host: 'localhost', state: { isProxy: false } }
                    ]
                    : [{ uuid: 'remote-node', host: 'localhost', state: { isProxy: false } }] }; }
        }
    });
    server.evaluate = Evaluate.init(server);
    server.tcp = await TCP.init(server);
    t.after(async () => {
        for (const socket of [...http.sockets, ...https.sockets]) socket.destroy();
        for (const port of [httpPort, httpsPort]) {
            if (server.tcp?.[port]?.listening) server.tcp[port].close();
        }
        await new Promise(resolve => backend.close(resolve));
    });

    assert.equal(server.tcp[httpPort].listening, false, 'TCP setup waits for local HTTP capabilities');
    assert.equal(server.tcp[httpsPort].listening, false, 'TCP setup waits for local HTTPS capabilities');
    server.http = { [httpPort]: http.target, [httpsPort]: https.target };
    await server.tcp.start();
    assert.equal(server.tcp[httpPort].listening, true);
    assert.equal(server.tcp[httpsPort].listening, true);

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
    const echoed = readUntil(proxiedClient, 'echo:client-data');
    proxiedClient.write('client-data');
    assert.match(await echoed, /echo:client-data/);
    proxiedClient.end();
    await once(proxiedClient, 'close');

    existingClient.destroy();
    proxiedClient.destroy();
    const closedHttp = once(server.tcp[httpPort], 'close');
    const closedHttps = once(server.tcp[httpsPort], 'close');
    server.tcp[httpPort].close();
    server.tcp[httpsPort].close();
    await Promise.all([closedHttp, closedHttps]);
    assert.equal(server.tcp[httpPort].listening, false);
    assert.equal(server.tcp[httpsPort].listening, false);

    await Promise.all([httpPort, httpsPort].map(port => new Promise((resolve, reject) => {
        const listener = server.tcp[port];
        listener.once('error', reject);
        listener.once('listening', resolve);
        listener.listen(port, '127.0.0.1');
    })));
    assert.equal(server.tcp[httpPort].listening, true);
    assert.equal(server.tcp[httpsPort].listening, true);
});

test('routed listeners fail closed when DB execution is unavailable', { timeout: 5000 }, async t => {
    const httpPort = await reservePort();
    const httpsPort = await reservePort();
    let localDispatches = 0;
    const application = new EventEmitter();
    application.on('connection', socket => { localDispatches++; socket.end('local'); });
    const server = Object.assign(new EventEmitter(), {
        isWorker: true,
        isPrimary: true,
        localIp: '127.0.0.1',
        state: { isProxy: false },
        config: {
            get: key => key === 'ports' ? { http: httpPort, https: httpsPort } : undefined,
            query: async () => ({})
        },
        http: { [httpPort]: application }
    });
    server.tcp = await (await import('../src/index.js')).default.init(server);
    await server.tcp.start();
    t.after(() => server.tcp.stop());

    const socket = await connect(httpPort);
    await once(socket, 'close');
    assert.equal(localDispatches, 0);
});
