import assert from 'node:assert/strict';
import test from 'node:test';
import TCP from '../src/index.js';

test('TCP creates and registers native listeners by port without listening', async () => {
    const server = {
        config: {
            get: key => key === 'ports' ? { http: 8080, https: 8443 } : {},
            query: async () => ({})
        }
    };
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
});
