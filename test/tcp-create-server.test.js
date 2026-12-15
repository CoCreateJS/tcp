import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import TCP from '../src/index.js';

test('TCP creates and registers native listeners by port without listening', async () => {
    const server = Object.assign(new EventEmitter(), {
        isWorker: true,
        isPrimary: true,
        config: {
            get: key => key === 'ports' ? { http: 8080, https: 8443 } : {},
            query: async () => ({})
        }
    });
    const tcp = await TCP.init(server);

    assert.equal(typeof tcp.createServer, 'function');
    assert.equal(tcp[8080].listening, false);
    assert.equal(tcp[8443].listening, false);
    assert.equal(tcp[8443].secure, true);

    const additional = tcp.createServer(8081, false);
    assert.equal(tcp[8081], additional);
    assert.equal(typeof additional.listen, 'function');
    assert.equal(typeof additional.close, 'function');
    assert.equal(additional.listening, false);

    const smtp = tcp.createServer(8082, false, { onConnection() {}, proxy: false });
    assert.equal(tcp[8082], smtp);
    assert.equal(smtp.listening, false);
    const callbackListener = tcp.createServer(8083, false, () => {});
    assert.equal(tcp[8083], callbackListener);
});

test('TCP honors an operational cordon that predates its initialization', async () => {
    const server = Object.assign(new EventEmitter(), {
        isWorker: true,
        isPrimary: true,
        state: { isCordon: true },
        config: {
            get: key => key === 'ports' ? { http: 8080, https: 8443 } : undefined,
            query: async () => ({})
        }
    });
    const tcp = await TCP.init(server);
    server.emit('state.cordon', { value: true });
    await tcp.start();
    assert.equal(tcp.cordoned, true);
    assert.equal(tcp[8080].listening, false);
    assert.equal(tcp[8443].listening, false);
});

test('static TCP disablement omits default listeners', async () => {
    const server = Object.assign(new EventEmitter(), {
        isWorker: true,
        isPrimary: true,
        config: {
            get: key => key === 'ports' ? { http: 8080, https: 8443 } : key === 'tcp' ? { enabled: false } : undefined,
            query: async () => ({})
        }
    });
    const tcp = await TCP.init(server);
    assert.equal(tcp.enabled, false);
    assert.equal(tcp[8080], undefined);
    assert.equal(tcp[8443], undefined);
    assert.throws(() => tcp.createServer(8081, false), /TCP is disabled/);
});
