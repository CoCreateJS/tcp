import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { connect as connectTcp, createServer as createNetServer } from 'node:net';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import Evaluate from '../../evaluate/src/server.js';
import TCP from '../src/index.js';
import {
    parseClientHelloServerName,
    readClientHelloServerName,
    resolveProxyDestinations
} from '../src/index.js';

const uint16 = value => { const buffer = Buffer.alloc(2); buffer.writeUInt16BE(value); return buffer; };
const record = handshake => Buffer.concat([Buffer.from([22, 3, 1]), uint16(handshake.length), handshake]);

function clientHello(hostname) {
    const name = Buffer.from(hostname);
    const names = Buffer.concat([uint16(name.length + 3), Buffer.from([0]), uint16(name.length), name]);
    const sni = Buffer.concat([uint16(0), uint16(names.length), names]);
    const body = Buffer.concat([
        Buffer.from([3, 3]), Buffer.alloc(32), Buffer.from([0]),
        uint16(2), Buffer.from([19, 1]), Buffer.from([1, 0]), uint16(sni.length), sni
    ]);
    const handshake = Buffer.alloc(4);
    handshake[0] = 1;
    handshake.writeUIntBE(body.length, 1, 3);
    return record(Buffer.concat([handshake, body]));
}

async function reservePort() {
    const server = createNetServer();
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = server.address().port;
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    return port;
}

function connectAndRead(port) {
    return new Promise((resolve, reject) => {
        const socket = connectTcp(port, '127.0.0.1');
        let data = '';
        socket.on('data', chunk => { data += chunk.toString(); });
        socket.once('error', reject);
        socket.once('close', () => resolve(data));
    });
}

test('parses fragmented ClientHello records and restores every inspected byte', async () => {
    const hello = clientHello('Tenant.Example.test');
    assert.deepEqual(parseClientHelloServerName(hello), { complete: true, serverName: 'tenant.example.test' });
    const handshake = hello.subarray(5);
    const splitAt = 19;
    const fragmented = Buffer.concat([record(handshake.subarray(0, splitAt)), record(handshake.subarray(splitAt))]);
    assert.deepEqual(parseClientHelloServerName(fragmented), { complete: true, serverName: 'tenant.example.test' });
    const socket = new PassThrough();
    const result = readClientHelloServerName(socket, { timeoutMs: 100 });
    socket.write(fragmented);
    assert.equal(await result, 'tenant.example.test');
    assert.deepEqual(socket.read(), fragmented);
    socket.destroy();
});

test('handles plaintext, malformed ClientHello data, disconnects, and inspection timeout', async () => {
    assert.deepEqual(parseClientHelloServerName(Buffer.from('plaintext')), { complete: true, serverName: null });
    assert.deepEqual(parseClientHelloServerName(record(Buffer.from([0, 0, 0, 0]))), { complete: true, serverName: null });

    const disconnected = new PassThrough();
    const disconnectedResult = readClientHelloServerName(disconnected, { timeoutMs: 100 });
    disconnected.destroy();
    assert.equal(await disconnectedResult, null);

    const silent = new PassThrough();
    assert.equal(await readClientHelloServerName(silent, { timeoutMs: 5 }), null);
    silent.destroy();

    const oversizedHandshake = Buffer.concat([
        Buffer.from([1, 255, 255, 255]), Buffer.alloc(68_000)
    ]);
    const records = [];
    for (let offset = 0; offset < oversizedHandshake.length; offset += 17_000)
        records.push(record(oversizedHandshake.subarray(offset, offset + 17_000)));
    assert.deepEqual(parseClientHelloServerName(Buffer.concat(records)), { complete: true, serverName: null });
});

test('executes complete proxy envelopes lazily in query and destination order', async () => {
    const calls = [];
    const first = { execute: 'db.object.read', organizationId: 'org', host: 'example.test', array: 'servers', filter: { query: { uuid: 'local' }, limit: 1 } };
    const second = { execute: 'db.object.read', organizationId: 'org', host: 'example.test', array: 'servers', filter: { query: { 'state.isProxy': false }, sort: [{ key: 'uuid', direction: 'asc' }] } };
    const server = { db: { execute: async query => {
        calls.push(query);
        return { object: query.filter.query.uuid ? [{ uuid: 'local' }] : [{ uuid: 'a' }, { uuid: 'b' }] };
    } } };
    const iterator = resolveProxyDestinations(server, [first, second]);
    assert.deepEqual((await iterator.next()).value, { uuid: 'local' });
    assert.equal(calls.length, 1, 'later query waits until the first result is exhausted');
    assert.deepEqual((await iterator.next()).value, { uuid: 'a' });
    assert.deepEqual((await iterator.next()).value, { uuid: 'b' });
    assert.equal((await iterator.next()).done, true);
    assert.deepEqual(calls, [first, second]);
    assert.deepEqual(first.filter.query, { uuid: 'local' }, 'shared query objects remain unchanged');
});

test('merges static and dynamic config per connection, replaces arrays, and supports dotted keys', { timeout: 5000 }, async t => {
    const httpPort = await reservePort();
    const httpsPort = await reservePort();
    const staticConfig = {
        'proxy[0].execute': 'db.object.read',
        'proxy[0].organizationId': '$server.organizationId',
        'proxy[0].host': '$server.host',
        'proxy[0].array': 'servers',
        'proxy[0].filter.query.uuid': 'static-server'
    };
    const queryResults = [
        { proxy: [{ execute: 'db.object.read', organizationId: '$server.organizationId', host: '$server.host', array: 'servers', filter: { query: { uuid: 'dynamic-server' } } }] },
        { proxy: [] },
        {},
        { enabled: false }
    ];
    let configQueries = 0;
    let evaluations = 0;
    const dbQueries = [];
    const application = new EventEmitter();
    application.on('connection', socket => socket.end('local'));
    const server = Object.assign(new EventEmitter(), {
        isWorker: true,
        isPrimary: true,
        bindIp: '127.0.0.1',
        id: 'config-server',
        workerId: 0,
        organizationId: 'config-org',
        host: 'config.example.test',
        state: { isProxy: false },
        config: {
            get: key => key === 'ports' ? { http: httpPort, https: httpsPort } : key === 'tcp' ? staticConfig : undefined,
            query: async () => queryResults[configQueries++] || {}
        },
        db: { async execute(request) {
            dbQueries.push(request);
            return { object: [{ uuid: 'config-server', workerId: 0, state: { isProxy: false } }] };
        } },
        http: { [httpPort]: application }
    });
    const evaluate = Evaluate.init(server);
    server.evaluate = async options => { evaluations++; return evaluate(options); };
    server.tcp = await TCP.init(server);
    await server.tcp.start();
    t.after(() => server.tcp.stop());

    assert.equal(await connectAndRead(httpPort), 'local');
    assert.equal(await connectAndRead(httpPort), 'local', 'an explicitly empty dynamic proxy array dispatches locally');
    assert.equal(await connectAndRead(httpPort), 'local');
    assert.equal(await connectAndRead(httpPort), 'local', 'dynamic disablement bypasses DB routing for an eligible local server');
    assert.deepEqual(dbQueries.map(request => request.filter.query.uuid), ['dynamic-server', 'static-server']);
    assert.equal(configQueries, 4);
    assert.equal(evaluations, 4, 'the combined effective configuration is evaluated once per connection');
    assert.equal(staticConfig['proxy[0].filter.query.uuid'], 'static-server');
});

test('dispatches locally when TCP proxy config is omitted', { timeout: 5000 }, async t => {
    const httpPort = await reservePort();
    const application = new EventEmitter();
    application.on('connection', socket => socket.end('local'));
    let dbQueries = 0;
    const server = Object.assign(new EventEmitter(), {
        isWorker: true,
        isPrimary: true,
        bindIp: '127.0.0.1',
        id: 'local-server',
        state: { isProxy: false },
        config: {
            get: key => key === 'ports' ? { http: httpPort } : key === 'tcp' ? {} : undefined,
            query: async () => ({})
        },
        db: { async execute() { dbQueries++; return { object: [] }; } },
        http: { [httpPort]: application }
    });
    server.evaluate = Evaluate.init(server);
    server.tcp = await TCP.init(server);
    await server.tcp.start();
    t.after(() => server.tcp.stop());

    assert.equal(await connectAndRead(httpPort), 'local');
    assert.equal(dbQueries, 0, 'no proxy query is executed');
});

test('executes supplied query envelopes and propagates DB errors', async () => {
    let calls = 0;
    const server = { db: { execute: async () => { calls++; return { object: [] }; } } };
    const query = { execute: 'db.object.read', organizationId: 'org', host: 'example.test' };
    assert.deepEqual(await Array.fromAsync(resolveProxyDestinations(server, [query])), []);
    assert.equal(calls, 1);
    server.db.execute = async () => { throw new Error('DB unavailable'); };
    await assert.rejects(Array.fromAsync(resolveProxyDestinations(server, [query])), /DB unavailable/);
});

test('Evaluate exposes payload roots, preserves missing references, and isolates concurrent contexts', async () => {
    const server = { id: 'server-1', db: { execute: async request => request } };
    const evaluate = Evaluate.init(server);
    const ast = {
        organizationId: '$organizationId', host: '$host', array: '$array', workerId: '$workerId',
        payloadOrganizationId: '$payload.organizationId', payloadHost: '$payload.host', serverId: '$server.id', missing: '$missing'
    };
    const [first, second] = await Promise.all([
        evaluate({ executeAST: ast, payload: { organizationId: 'org-a', host: 'a.test', array: 'clients', workerId: 2 } }),
        evaluate({ executeAST: ast, payload: { organizationId: 'org-b', host: 'b.test', array: 'servers', workerId: 3 } })
    ]);
    assert.equal(first.organizationId, 'org-a');
    assert.equal(first.host, 'a.test');
    assert.equal(first.array, '$array', 'array collides with a reserved Evaluate root');
    assert.equal(first.workerId, 2);
    assert.equal(first.payloadOrganizationId, 'org-a');
    assert.equal(first.payloadHost, 'a.test');
    assert.equal(first.serverId, 'server-1');
    assert.equal(first.missing, '$missing');
    assert.equal(second.organizationId, 'org-b');
    assert.equal(second.host, 'b.test');
    assert.equal(second.workerId, 3);
});

test('Evaluate turns explicit undefined and null roots into different results', async () => {
    const evaluate = Evaluate.init({ id: 'server-2', db: { execute: async request => request } });
    const result = await evaluate({
        executeAST: { undefinedValue: '$workerId', nullValue: '$nullable', missing: '$missing' },
        payload: { workerId: undefined, nullable: null }
    });
    assert.equal(result.undefinedValue, undefined);
    assert.equal(result.nullValue, null);
    assert.equal(result.missing, '$missing');
});

test('Evaluate treats omitted server host roots differently from unknown roots', async () => {
    const evaluate = Evaluate.init({ id: 'server-host-roots', db: { execute: async request => request } });
    const result = await evaluate({
        executeAST: { host: '$host', organizationId: '$organizationId', workerId: '$workerId', unknown: '$unknown' },
        payload: {}
    });
    assert.equal(result.host, undefined);
    assert.equal(result.organizationId, undefined);
    assert.equal(result.workerId, '$workerId');
    assert.equal(result.unknown, '$unknown');
});

test('Evaluate loses a missing connection reference during an initial partial pass', async () => {
    const evaluate = Evaluate.init({ id: 'server-3', db: { execute: async request => request } });
    const configured = await evaluate({
        executeAST: { organizationId: '$organizationId', host: '$host', serverId: '$server.id' },
        payload: { host: 'tenant.example.test' }
    });
    assert.equal(configured.organizationId, undefined);
    assert.equal(configured.host, 'tenant.example.test');
    assert.equal(configured.serverId, 'server-3');
    const connectionPass = await evaluate({ executeAST: configured, payload: { organizationId: 'org-1' } });
    assert.equal(connectionPass.organizationId, undefined, 'the removed reference cannot be resolved on a later pass');
});

test('Evaluate retains native DB operators but does not resolve $array in an object property', async () => {
    const evaluate = Evaluate.init({ id: 'server-4', db: { execute: async request => request } });
    const filter = { query: { age: { $gt: 18 }, state: { $in: ['ready', 'running'] } } };
    const result = await evaluate({
        executeAST: { array: '$array', payloadArray: '$payload.array', filter },
        payload: { array: 'clients' }
    });
    assert.equal(result.array, '$array');
    assert.equal(result.payloadArray, 'clients');
    assert.deepEqual(result.filter, filter);
});

test('Evaluate binds tenant context to server DB calls without mutating the request', async () => {
    let received;
    const server = { id: 'server-5', db: { async execute(request) { received = request; return request; } } };
    const evaluate = Evaluate.init(server);
    const original = { execute: 'db.object.read', array: 'servers' };
    const dbExecute = await evaluate({ executeAST: '$db.execute', payload: { organizationId: 'tenant-1', host: 'tenant.test' } });
    await dbExecute(original);
    assert.deepEqual(received, { ...original, organizationId: 'tenant-1', host: 'tenant.test' });
    assert.deepEqual(original, { execute: 'db.object.read', array: 'servers' });
});
