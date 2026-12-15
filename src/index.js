import { dotNotationToObject } from '@cocreate/utils';
import Net from 'node:net';

const CONNECT_TIMEOUT = 5000;
const CLIENT_HELLO_TIMEOUT = 5000;
const CLIENT_HELLO_MAX_BYTES = 64 * 1024;
const DEFAULT_TCP_CONFIG = {
    enabled: true,
    proxy: [
        {
            execute: 'db.object.read',
            organizationId: '$server.organizationId',
            host: '$server.host',
            array: 'servers',
            filter: {
                query: {
                    uuid: '$server.id',
                    'state.isProxy': false,
                    'primary.status': 'running'
                },
                limit: 1
            }
        },
        {
            execute: 'db.object.read',
            organizationId: '$server.organizationId',
            host: '$server.host',
            array: 'servers',
            filter: {
                query: {
                    'state.isProxy': false,
                    'state.isDNS': false,
                    'primary.status': 'running'
                },
                sort: [{ key: 'uuid', direction: 'asc' }],
                limit: 0
            }
        }
    ],
    affinity: null,
    filter: {
        query: { 'primary.status': 'running' },
        sort: [{ key: 'uuid', direction: 'asc' }],
        limit: 0
    }
};

/** Read an unsigned 16-bit integer if the requested range is available. */
function readUInt16(buffer, offset) {
    return offset + 2 <= buffer.length ? buffer.readUInt16BE(offset) : null;
}

/** Parse the SNI name from a complete TLS ClientHello handshake message. */
function parseClientHello(handshake) {
    if (handshake.length < 4 || handshake[0] !== 1) return { complete: true, serverName: null };
    const bodyLength = handshake.readUIntBE(1, 3);
    if (handshake.length < 4 + bodyLength) return { complete: false, serverName: null };

    const body = handshake.subarray(4, 4 + bodyLength);
    let offset = 34; // legacy_version and random
    if (offset >= body.length) return { complete: true, serverName: null };

    const sessionIdLength = body[offset++];
    offset += sessionIdLength;
    const cipherLength = readUInt16(body, offset);
    if (cipherLength === null) return { complete: true, serverName: null };
    offset += 2 + cipherLength;

    if (offset >= body.length) return { complete: true, serverName: null };
    const compressionLength = body[offset++];
    offset += compressionLength;
    const extensionsLength = readUInt16(body, offset);
    if (extensionsLength === null) return { complete: true, serverName: null };
    offset += 2;
    const extensionsEnd = Math.min(offset + extensionsLength, body.length);

    while (offset + 4 <= extensionsEnd) {
        const type = readUInt16(body, offset);
        const length = readUInt16(body, offset + 2);
        if (type === null || length === null || offset + 4 + length > extensionsEnd) break;
        offset += 4;
        const extensionEnd = offset + length;

        if (type === 0 && offset + 2 <= extensionEnd) {
            const namesLength = readUInt16(body, offset);
            let nameOffset = offset + 2;
            const namesEnd = namesLength === null ? offset : Math.min(nameOffset + namesLength, extensionEnd);
            while (nameOffset + 3 <= namesEnd) {
                const nameType = body[nameOffset++];
                const nameLength = readUInt16(body, nameOffset);
                if (nameLength === null) break;
                nameOffset += 2;
                if (nameOffset + nameLength > namesEnd) break;
                if (nameType === 0 && nameLength > 0) {
                    const serverName = body.toString('utf8', nameOffset, nameOffset + nameLength)
                        .trim().toLowerCase().replace(/\.$/, '');
                    return { complete: true, serverName: serverName || null };
                }
                nameOffset += nameLength;
            }
        }

        offset = extensionEnd;
    }

    return { complete: true, serverName: null };
}

/** Extract SNI from a TLS record stream without terminating or changing TLS. */
export function parseClientHelloServerName(input) {
    const buffer = Buffer.isBuffer(input) ? input : Buffer.from(input);
    const handshakeChunks = [];
    let handshakeLength = 0;
    let offset = 0;

    while (offset < buffer.length) {
        if (buffer.length - offset < 5) return { complete: false, serverName: null };
        if (buffer[offset] !== 22) return { complete: true, serverName: null };
        const recordLength = readUInt16(buffer, offset + 3);
        if (recordLength === null || recordLength > 18432) return { complete: true, serverName: null };
        if (buffer.length - offset < 5 + recordLength) return { complete: false, serverName: null };

        const record = buffer.subarray(offset + 5, offset + 5 + recordLength);
        handshakeChunks.push(record);
        handshakeLength += record.length;
        if (handshakeLength > CLIENT_HELLO_MAX_BYTES) return { complete: true, serverName: null };
        const handshake = Buffer.concat(handshakeChunks, handshakeLength);
        if (handshake.length >= 4) {
            const parsed = parseClientHello(handshake);
            if (parsed.complete) return parsed;
        }
        offset += 5 + recordLength;
    }

    return { complete: false, serverName: null };
}

/** Peek at the ClientHello and put every consumed byte back for the HTTPS server. */
export function readClientHelloServerName(socket, { timeoutMs = CLIENT_HELLO_TIMEOUT, maxBytes = CLIENT_HELLO_MAX_BYTES } = {}) {
    socket.pause();
    return new Promise(resolve => {
        const chunks = [];
        let size = 0;
        let settled = false;
        const timer = setTimeout(() => finish(null), timeoutMs);
        timer.unref?.();

        const cleanup = () => {
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onEnd);
            socket.off('close', onEnd);
        };
        const finish = serverName => {
            if (settled) return;
            settled = true;
            cleanup();
            socket.pause();
            const initialBytes = Buffer.concat(chunks, size);
            if (initialBytes.length && !socket.destroyed) socket.unshift(initialBytes);
            resolve(serverName);
        };
        const onEnd = () => finish(null);
        const onData = chunk => {
            const bytes = Buffer.from(chunk);
            chunks.push(bytes);
            size += bytes.length;
            if (size > maxBytes) return finish(null);
            const parsed = parseClientHelloServerName(Buffer.concat(chunks, size));
            if (parsed.complete) finish(parsed.serverName);
        };

        socket.on('data', onData);
        socket.once('error', onEnd);
        socket.once('close', onEnd);
        socket.resume();
    });
}

/** Resolve an SNI hostname through the existing organization CRUD helper. */
export async function resolveOrganizationForHost(server, host) {
    if (!host || typeof server?.db?.getOrganization !== 'function') return null;
    try {
        let organization = await server.db.getOrganization({ host });
        if (organization?.object) {
            organization = Array.isArray(organization.object) ? organization.object[0] : organization.object;
        } else if (Array.isArray(organization)) {
            organization = organization[0];
        }
        return organization?.uuid ? { host, organizationId: String(organization.uuid) } : null;
    } catch (error) {
        console.error('[@cocreate/tcp] Failed to resolve organization for TCP affinity:', error.message);
        return null;
    }
}

/** Resolve organization context only for locally accepted affinity connections. */
export async function inspectOrganizationAffinity(server, socket, config = server.tcp, tcp = server.tcp) {
    if ((server.isProxy === true || (server.isProxy !== false && server.state?.isProxy)) || config?.affinity !== 'organization') return null;
    const host = await readClientHelloServerName(socket);
    if (!host) return null;
    const organization = await resolveOrganizationForHost(server, host);
    if (organization) tcp?.organizationBySocket?.set(socket, organization);
    return organization;
}

async function resolveTcpConfig(server, staticConfig) {
    const config = dotNotationToObject(structuredClone(staticConfig), structuredClone(DEFAULT_TCP_CONFIG));
    const dynamic = await server.config?.query?.('tcp');
    const combined = dotNotationToObject(dynamic || {}, config);
    return typeof server.evaluate === 'function'
        ? await server.evaluate({ executeAST: combined })
        : combined;
}

/** Resolve configured destinations lazily, preserving query and result order. */
export async function* resolveProxyDestinations(server, proxy, payload = {}) {
    if (!Array.isArray(proxy)) throw new TypeError('TCP proxy configuration must be an array.');
    for (const entry of proxy) {
        const query = typeof server.evaluate === 'function'
            ? await server.evaluate({ executeAST: structuredClone(entry), payload })
            : structuredClone(entry);
        if (!query || typeof query !== 'object' || Array.isArray(query))
            throw new TypeError('TCP proxy query must resolve to an execution envelope.');
        if (typeof query.organizationId !== 'string' || !query.organizationId ||
            query.organizationId.startsWith('$') ||
            typeof query.host !== 'string' || !query.host || query.host.startsWith('$')) continue;
        const response = await server.db.execute(query);
        if (response?.error?.length) throw new Error('TCP proxy query failed.');
        const destinations = response?.object;
        if (Array.isArray(destinations)) {
            for (const destination of destinations) {
                if (destination && typeof destination === 'object') yield destination;
            }
        } else if (destinations && typeof destinations === 'object') {
            yield destinations;
        }
    }
}

function forwardDestination(client, port, hostname) {
    return new Promise(resolve => {
        if (client.destroyed) return resolve(false);
        const upstream = Net.connect(port, hostname);
        let connected = false;
        const timeout = setTimeout(() => upstream.destroy(new Error('Peer connection timed out.')), CONNECT_TIMEOUT);
        timeout.unref?.();
        const onClientClose = () => upstream.destroy();
        client.once('close', onClientClose);
        client.on('error', onClientClose);
        upstream.once('connect', () => {
            clearTimeout(timeout);
            connected = true;
            if (client.destroyed) upstream.destroy();
            else {
                client.pipe(upstream);
                upstream.pipe(client);
            }
            resolve(true);
        });
        upstream.on('error', () => {
            if (connected) client.destroy();
        });
        upstream.once('close', () => {
            clearTimeout(timeout);
            client.off('close', onClientClose);
            client.off('error', onClientClose);
            if (!connected) resolve(false);
            else if (!client.destroyed) client.destroy();
        });
    });
}

function createListener(server, tcp, port, secure) {
    return Net.createServer(socket => {
        socket.pause();
        const onError = () => {};
        socket.on('error', onError);
        const isAvailable = () => !socket.destroyed && !socket.readableEnded && !socket.writableEnded;
        const release = () => socket.off('error', onError);

        void (async () => {
            try {
                const config = await resolveTcpConfig(server, tcp.config);
                if (!isAvailable()) return;
                const registeredHandler = tcp.handlers.get(port);

                const local = () => {
                    release();
                    if (registeredHandler?.onConnection) return registeredHandler.onConnection(socket);
                    const application = server.http?.[port];
                    if (!application) return socket.destroy();
                    application.emit('connection', socket);
                };
                const mustProxy = () => server.isProxy === true ||
                    (server.isProxy !== false && server.state?.isProxy);
                if (registeredHandler?.proxy === false ||
                    (!server.db?.execute && !mustProxy())) return local();

                let payload = {};
                if (secure) {
                    const host = await readClientHelloServerName(socket);
                    if (!isAvailable()) return;
                    if (host) {
                        const organization = await resolveOrganizationForHost(server, host);
                        payload = organization || { host };
                        if (organization && config.affinity === 'organization')
                            tcp.organizationBySocket.set(socket, organization);
                    }
                }

                for await (const destination of resolveProxyDestinations(server, config.proxy, payload)) {
                    if (!isAvailable()) return;
                    const serverId = destination.serverId ?? destination.uuid;
                    if (!serverId) continue;
                    const workerId = destination.workerId;
                    const sameServer = serverId === server.id;
                    if (sameServer && mustProxy()) continue;
                    if (sameServer && (workerId == null || workerId === server.workerId)) {
                        if (!tcp.cordoned) return local();
                        continue;
                    }
                    const workerPort = Number(destination.workerHttpsPort);
                    if (workerId != null && (!secure || !Number.isInteger(workerPort) ||
                        workerPort < 1 || workerPort > 65535)) continue;
                    if (!sameServer && !destination.host) continue;
                    const hostname = sameServer ? '127.0.0.1' : `${serverId}.${destination.host}`;
                    if (await forwardDestination(socket, workerId == null ? port : workerPort, hostname)) {
                        release();
                        return;
                    }
                }
                socket.destroy();
            } catch (error) {
                console.error('[@cocreate/tcp] TCP connection setup failed:', error.message);
                if (isAvailable()) socket.destroy();
            } finally {
                if (!isAvailable()) release();
            }
        })();
    });
}

/** Creates port-keyed public TCP listeners and routes accepted sockets locally or to peers. */
async function init(server) {
    if (!server) throw new TypeError('TCP.init requires a server instance.');

    const isWorker = server.isWorker ?? true;
    const isPrimary = server.isPrimary ?? true;
    const configuredProxy = server.config?.get?.('isProxy');
    if ((server.isProxy === undefined || server.isProxy === null) && configuredProxy !== undefined && configuredProxy !== null)
        server.isProxy = configuredProxy === true || configuredProxy === 'true';

    const ports = server.config?.get?.('ports') || {};
    const staticConfig = server.config?.get?.('tcp') || {};
    const tcpConfig = dotNotationToObject(structuredClone(staticConfig), structuredClone(DEFAULT_TCP_CONFIG));
    const tcp = {
        config: tcpConfig,
        enabled: isWorker && tcpConfig.enabled !== false,
        cordoned: false,
        affinity: staticConfig.affinity ?? null,
        organizationBySocket: new WeakMap(),
        handlers: new Map(),
        createServer(port, secure = Number(port) === Number(ports.https ?? 443), options = {}, legacyOptions = {}) {
            if (!tcp.enabled) throw new Error('TCP is disabled.');
            if (secure && typeof secure === 'object') {
                options = secure;
                secure = Number(port) === Number(ports.https ?? 443);
            }
            const onConnection = typeof options === 'function' ? options : undefined;
            const settings = typeof options === 'function' ? legacyOptions : options;
            const serverPort = Number(port);
            if (!Number.isInteger(serverPort) || serverPort < 0 || serverPort > 65535) {
                throw new RangeError(`Invalid TCP server port: ${port}`);
            }
            if (tcp[serverPort]) {
                if (tcp[serverPort].secure !== Boolean(secure)) {
                    throw new Error(`TCP port ${serverPort} is already registered with a different security mode.`);
                }
                if (Boolean(tcp[serverPort].raw) !== Boolean(settings.raw))
                    throw new Error(`TCP port ${serverPort} is already registered with a different listener mode.`);
                if (typeof onConnection === 'function') tcp.handlers.set(serverPort, { onConnection, proxy: settings.proxy !== false });
                return tcp[serverPort];
            }
            const raw = settings.raw === true;
            const listener = raw ? Net.createServer() : createListener(server, tcp, serverPort, Boolean(secure));
            if (typeof onConnection === 'function') tcp.handlers.set(serverPort, { onConnection, proxy: settings.proxy !== false });
            if (raw) {
                const emit = listener.emit;
                listener.emit = function (event, ...args) {
                    if (event === 'connection' && tcp.cordoned) { args[0].destroy(); return true; }
                    return emit.call(this, event, ...args);
                };
            }
            listener.port = serverPort;
            listener.secure = Boolean(secure);
            listener.raw = raw;
            tcp[serverPort] = listener;
            listener.on('listening', reportReadiness);
            listener.on('close', reportReadiness);
            listener.on('error', error => console.error(`[@cocreate/tcp] Listener on ${serverPort} failed:`, error.message));
            return listener;
        }
    };

    const reportReadiness = () => {
        const listeners = getNativeServers(tcp).filter(listener => !listener.raw && !listener.managedByDns);
        if (!listeners.length) return;
        const listening = listeners.every(listener => listener.listening);
        if (listening === tcp.reportedListening) return;
        // The first listener can open before the second during worker startup.
        if (!listening && tcp.reportedListening === undefined) return;
        tcp.reportedListening = listening;
        if (!isPrimary && isWorker && process.connected && server.send) {
            Promise.resolve(server.send({ execute: 'worker.listening', state: listening }))
                .catch(error => console.error('[@cocreate/tcp] Failed to report worker listener state:', error.message));
        }
    };
    if (isWorker && tcpConfig.enabled !== false) {
        const configured = new Map([
            [Number(ports.http ?? 80), false],
            [Number(ports.https ?? 443), true]
        ]);
        for (const [port, secure] of configured) tcp.createServer(port, secure);
    }
    const listeners = () => getNativeServers(tcp).filter(listener => !listener.raw && !listener.managedByDns);
    let pending = Promise.resolve();
    const serialize = action => {
        const next = pending.then(action);
        pending = next.catch(() => {});
        return next;
    };
    const start = () => serialize(async () => {
        if (!tcp.enabled) return;
        await Promise.all(listeners().map(listener => {
            if (listener.listening) return;
            return new Promise((resolve, reject) => {
                const onError = error => { listener.off('listening', onListening); reject(error); };
                const onListening = () => { listener.off('error', onError); resolve(); };
                listener.once('error', onError);
                listener.once('listening', onListening);
                try { listener.listen(listener.port, listener.options?.address || process.env.BIND_IP || server.bindIp || '0.0.0.0'); }
                catch (error) { listener.off('error', onError); listener.off('listening', onListening); reject(error); }
            });
        }));
    });
    const stop = () => serialize(() => Promise.all(listeners().filter(listener => listener.listening).map(listener =>
        new Promise((resolve, reject) => {
            listener.close(error => error ? reject(error) : resolve());
            server.emit?.('edgeListenerClosing', { listener });
        }))));
    const onCordon = ({ value }) => {
        tcp.cordoned = Boolean(value);
    };
    tcp.start = start;
    tcp.stop = stop;
    if (typeof server.on === 'function') {
        server.on('state.cordon', onCordon);
        server.on('server.ready', start);
    }
    (server.shutdownHandlers ??= new Set()).add(async () => {
        tcp.cordoned = true;
        server.off?.('state.cordon', onCordon);
        server.off?.('server.ready', start);
        await stop();
    });
    // Standalone callers without a composition lifecycle can start immediately.
    if (typeof server.on !== 'function' || (server.isWorker === undefined && server.isPrimary === undefined)) await start();
    return tcp;
}

function getNativeServers(registry) {
    return Object.entries(registry || {})
        .filter(([key, value]) => /^\d+$/.test(key) && value && typeof value.listen === 'function')
        .map(([, value]) => value);
}

export default { init };
) ||
            typeof query.host !== 'string' || !query.host || query.host.startsWith('
    const response = await server.db.execute({
        execute: 'db.object.read',
        array: 'servers',
        filter,
        organizationId: server.organizationId,
        host: server.host
    });
    const peers = response?.object;
    return peers
        .filter(peer => peer.uuid && peer.uuid !== server.id && peer.host &&
            !peer.state?.isDNS && !peer.state?.isProxy)
        .map(peer => ({ uuid: peer.uuid, hostname: `${peer.uuid}.${peer.host}` }));
}

function forwardConnection(server, client, port, peers) {
    let index = 0;
    let activeUpstream;

    client.once('close', () => activeUpstream?.destroy());
    client.on('error', () => activeUpstream?.destroy());

    const tryNextPeer = () => {
        if (client.destroyed) return;
        const peer = peers[index++];
        if (!peer) {
            client.destroy();
            return;
        }

        const upstream = Net.connect(port, peer.hostname);
        activeUpstream = upstream;
        let connected = false;
        let failed = false;
        const timeout = setTimeout(() => upstream.destroy(new Error('Peer connection timed out.')), CONNECT_TIMEOUT);
        timeout.unref?.();

        const failAttempt = () => {
            if (connected || failed) return;
            failed = true;
            clearTimeout(timeout);
            upstream.destroy();
            tryNextPeer();
        };

        upstream.once('connect', () => {
            connected = true;
            clearTimeout(timeout);
            if (client.destroyed) {
                upstream.destroy();
                return;
            }
            client.pipe(upstream);
            upstream.pipe(client);
        });

        upstream.on('error', () => {
            clearTimeout(timeout);
            if (!connected) {
                failAttempt();
            } else {
                client.destroy();
            }
        });

        upstream.once('close', () => {
            clearTimeout(timeout);
            if (!connected && !client.destroyed) failAttempt();
        });

    };

    tryNextPeer();
}

function createListener(server, tcp, port, secure) {
    return Net.createServer(socket => {
        socket.pause();
        const onError = () => {};
        socket.on('error', onError);
        const isAvailable = () => !socket.destroyed && !socket.readableEnded && !socket.writableEnded;
        const release = () => socket.off('error', onError);

        void (async () => {
            try {
                const config = await resolveTcpConfig(server, tcp.config);
                if (!isAvailable()) return;
                const registeredHandler = tcp.handlers.get(port);

                if (registeredHandler?.proxy !== false && (server.isProxy === true || (server.isProxy !== false && server.state?.isProxy))) {
                    const peers = await loadPeers(server, config.filter);
                    if (!isAvailable()) return;
                    release();
                    forwardConnection(server, socket, port, peers);
                    return;
                }

                if (secure && config.affinity === 'organization') {
                    await inspectOrganizationAffinity(server, socket, config, tcp);
                    if (!isAvailable()) return;
                }
                release();
                if (registeredHandler?.onConnection) {
                    registeredHandler.onConnection(socket);
                    return;
                }
                const application = server.http?.[port];
                if (!application) {
                    socket.destroy();
                    return;
                }
                application.emit('connection', socket);
            } catch (error) {
                console.error('[@cocreate/tcp] TCP connection setup failed:', error.message);
                if (isAvailable()) socket.destroy();
            } finally {
                if (!isAvailable()) release();
            }
        })();
    });
}

/** Creates port-keyed public TCP listeners and routes accepted sockets locally or to peers. */
async function init(server) {
    if (!server) throw new TypeError('TCP.init requires a server instance.');

    const isWorker = server.isWorker ?? true;
    const isPrimary = server.isPrimary ?? true;
    const configuredProxy = server.config?.get?.('isProxy');
    if ((server.isProxy === undefined || server.isProxy === null) && configuredProxy !== undefined && configuredProxy !== null)
        server.isProxy = configuredProxy === true || configuredProxy === 'true';

    const ports = server.config?.get?.('ports') || {};
    const staticConfig = server.config?.get?.('tcp') || {};
    const tcpConfig = dotNotationToObject(structuredClone(staticConfig), structuredClone(DEFAULT_TCP_CONFIG));
    const tcp = {
        config: tcpConfig,
        enabled: isWorker && tcpConfig.enabled !== false,
        cordoned: false,
        affinity: staticConfig.affinity ?? null,
        organizationBySocket: new WeakMap(),
        handlers: new Map(),
        createServer(port, secure = Number(port) === Number(ports.https ?? 443), options = {}, legacyOptions = {}) {
            if (!tcp.enabled) throw new Error('TCP is disabled.');
            if (secure && typeof secure === 'object') {
                options = secure;
                secure = Number(port) === Number(ports.https ?? 443);
            }
            const onConnection = typeof options === 'function' ? options : undefined;
            const settings = typeof options === 'function' ? legacyOptions : options;
            const serverPort = Number(port);
            if (!Number.isInteger(serverPort) || serverPort < 0 || serverPort > 65535) {
                throw new RangeError(`Invalid TCP server port: ${port}`);
            }
            if (tcp[serverPort]) {
                if (tcp[serverPort].secure !== Boolean(secure)) {
                    throw new Error(`TCP port ${serverPort} is already registered with a different security mode.`);
                }
                if (Boolean(tcp[serverPort].raw) !== Boolean(settings.raw))
                    throw new Error(`TCP port ${serverPort} is already registered with a different listener mode.`);
                if (typeof onConnection === 'function') tcp.handlers.set(serverPort, { onConnection, proxy: settings.proxy !== false });
                return tcp[serverPort];
            }
            const raw = settings.raw === true;
            const listener = raw ? Net.createServer() : createListener(server, tcp, serverPort, Boolean(secure));
            if (typeof onConnection === 'function') tcp.handlers.set(serverPort, { onConnection, proxy: settings.proxy !== false });
            if (raw) {
                const emit = listener.emit;
                listener.emit = function (event, ...args) {
                    if (event === 'connection' && tcp.cordoned) { args[0].destroy(); return true; }
                    return emit.call(this, event, ...args);
                };
            }
            listener.port = serverPort;
            listener.secure = Boolean(secure);
            listener.raw = raw;
            tcp[serverPort] = listener;
            listener.on('listening', reportReadiness);
            listener.on('close', reportReadiness);
            listener.on('error', error => console.error(`[@cocreate/tcp] Listener on ${serverPort} failed:`, error.message));
            return listener;
        }
    };

    const reportReadiness = () => {
        const listeners = getNativeServers(tcp).filter(listener => !listener.raw && !listener.managedByDns);
        if (!listeners.length) return;
        const listening = listeners.every(listener => listener.listening);
        if (listening === tcp.reportedListening) return;
        // The first listener can open before the second during worker startup.
        if (!listening && tcp.reportedListening === undefined) return;
        tcp.reportedListening = listening;
        if (!isPrimary && isWorker && process.connected && server.send) {
            Promise.resolve(server.send({ execute: 'worker.listening', state: listening }))
                .catch(error => console.error('[@cocreate/tcp] Failed to report worker listener state:', error.message));
        }
    };
    if (isWorker && tcpConfig.enabled !== false) {
        const configured = new Map([
            [Number(ports.http ?? 80), false],
            [Number(ports.https ?? 443), true]
        ]);
        for (const [port, secure] of configured) tcp.createServer(port, secure);
    }
    const listeners = () => getNativeServers(tcp).filter(listener => !listener.raw && !listener.managedByDns);
    let pending = Promise.resolve();
    const serialize = action => {
        const next = pending.then(action);
        pending = next.catch(() => {});
        return next;
    };
    const start = () => serialize(async () => {
        if (!tcp.enabled) return;
        await Promise.all(listeners().map(listener => {
            if (listener.listening) return;
            return new Promise((resolve, reject) => {
                const onError = error => { listener.off('listening', onListening); reject(error); };
                const onListening = () => { listener.off('error', onError); resolve(); };
                listener.once('error', onError);
                listener.once('listening', onListening);
                try { listener.listen(listener.port, listener.options?.address || process.env.BIND_IP || server.bindIp || '0.0.0.0'); }
                catch (error) { listener.off('error', onError); listener.off('listening', onListening); reject(error); }
            });
        }));
    });
    const stop = () => serialize(() => Promise.all(listeners().filter(listener => listener.listening).map(listener =>
        new Promise((resolve, reject) => {
            listener.close(error => error ? reject(error) : resolve());
            server.emit?.('edgeListenerClosing', { listener });
        }))));
    const onCordon = ({ value }) => {
        tcp.cordoned = Boolean(value);
    };
    tcp.start = start;
    tcp.stop = stop;
    if (typeof server.on === 'function') {
        server.on('state.cordon', onCordon);
        server.on('server.ready', start);
    }
    (server.shutdownHandlers ??= new Set()).add(async () => {
        tcp.cordoned = true;
        server.off?.('state.cordon', onCordon);
        server.off?.('server.ready', start);
        await stop();
    });
    // Standalone callers without a composition lifecycle can start immediately.
    if (typeof server.on !== 'function' || (server.isWorker === undefined && server.isPrimary === undefined)) await start();
    return tcp;
}

function getNativeServers(registry) {
    return Object.entries(registry || {})
        .filter(([key, value]) => /^\d+$/.test(key) && value && typeof value.listen === 'function')
        .map(([, value]) => value);
}

export default { init };
)) continue;
        const response = await server.db.execute(query);
        if (response?.error?.length) throw new Error('TCP proxy query failed.');
        const destinations = response?.object;
        if (Array.isArray(destinations)) {
            for (const destination of destinations) {
                if (destination && typeof destination === 'object') yield destination;
            }
        } else if (destinations && typeof destinations === 'object') {
            yield destinations;
        }
    }
}

async function loadPeers(server, filter) {
    const response = await server.db.execute({
        execute: 'db.object.read',
        array: 'servers',
        filter,
        organizationId: server.organizationId,
        host: server.host
    });
    const peers = response?.object;
    return peers
        .filter(peer => peer.uuid && peer.uuid !== server.id && peer.host &&
            !peer.state?.isDNS && !peer.state?.isProxy)
        .map(peer => ({ uuid: peer.uuid, hostname: `${peer.uuid}.${peer.host}` }));
}

function forwardConnection(server, client, port, peers) {
    let index = 0;
    let activeUpstream;

    client.once('close', () => activeUpstream?.destroy());
    client.on('error', () => activeUpstream?.destroy());

    const tryNextPeer = () => {
        if (client.destroyed) return;
        const peer = peers[index++];
        if (!peer) {
            client.destroy();
            return;
        }

        const upstream = Net.connect(port, peer.hostname);
        activeUpstream = upstream;
        let connected = false;
        let failed = false;
        const timeout = setTimeout(() => upstream.destroy(new Error('Peer connection timed out.')), CONNECT_TIMEOUT);
        timeout.unref?.();

        const failAttempt = () => {
            if (connected || failed) return;
            failed = true;
            clearTimeout(timeout);
            upstream.destroy();
            tryNextPeer();
        };

        upstream.once('connect', () => {
            connected = true;
            clearTimeout(timeout);
            if (client.destroyed) {
                upstream.destroy();
                return;
            }
            client.pipe(upstream);
            upstream.pipe(client);
        });

        upstream.on('error', () => {
            clearTimeout(timeout);
            if (!connected) {
                failAttempt();
            } else {
                client.destroy();
            }
        });

        upstream.once('close', () => {
            clearTimeout(timeout);
            if (!connected && !client.destroyed) failAttempt();
        });

    };

    tryNextPeer();
}

function createListener(server, tcp, port, secure) {
    return Net.createServer(socket => {
        socket.pause();
        const onError = () => {};
        socket.on('error', onError);
        const isAvailable = () => !socket.destroyed && !socket.readableEnded && !socket.writableEnded;
        const release = () => socket.off('error', onError);

        void (async () => {
            try {
                const config = await resolveTcpConfig(server, tcp.config);
                if (!isAvailable()) return;
                const registeredHandler = tcp.handlers.get(port);

                if (registeredHandler?.proxy !== false && (server.isProxy === true || (server.isProxy !== false && server.state?.isProxy))) {
                    const peers = await loadPeers(server, config.filter);
                    if (!isAvailable()) return;
                    release();
                    forwardConnection(server, socket, port, peers);
                    return;
                }

                if (secure && config.affinity === 'organization') {
                    await inspectOrganizationAffinity(server, socket, config, tcp);
                    if (!isAvailable()) return;
                }
                release();
                if (registeredHandler?.onConnection) {
                    registeredHandler.onConnection(socket);
                    return;
                }
                const application = server.http?.[port];
                if (!application) {
                    socket.destroy();
                    return;
                }
                application.emit('connection', socket);
            } catch (error) {
                console.error('[@cocreate/tcp] TCP connection setup failed:', error.message);
                if (isAvailable()) socket.destroy();
            } finally {
                if (!isAvailable()) release();
            }
        })();
    });
}

/** Creates port-keyed public TCP listeners and routes accepted sockets locally or to peers. */
async function init(server) {
    if (!server) throw new TypeError('TCP.init requires a server instance.');

    const isWorker = server.isWorker ?? true;
    const isPrimary = server.isPrimary ?? true;
    const configuredProxy = server.config?.get?.('isProxy');
    if ((server.isProxy === undefined || server.isProxy === null) && configuredProxy !== undefined && configuredProxy !== null)
        server.isProxy = configuredProxy === true || configuredProxy === 'true';

    const ports = server.config?.get?.('ports') || {};
    const staticConfig = server.config?.get?.('tcp') || {};
    const tcpConfig = dotNotationToObject(structuredClone(staticConfig), structuredClone(DEFAULT_TCP_CONFIG));
    const tcp = {
        config: tcpConfig,
        enabled: isWorker && tcpConfig.enabled !== false,
        cordoned: false,
        affinity: staticConfig.affinity ?? null,
        organizationBySocket: new WeakMap(),
        handlers: new Map(),
        createServer(port, secure = Number(port) === Number(ports.https ?? 443), options = {}, legacyOptions = {}) {
            if (!tcp.enabled) throw new Error('TCP is disabled.');
            if (secure && typeof secure === 'object') {
                options = secure;
                secure = Number(port) === Number(ports.https ?? 443);
            }
            const onConnection = typeof options === 'function' ? options : undefined;
            const settings = typeof options === 'function' ? legacyOptions : options;
            const serverPort = Number(port);
            if (!Number.isInteger(serverPort) || serverPort < 0 || serverPort > 65535) {
                throw new RangeError(`Invalid TCP server port: ${port}`);
            }
            if (tcp[serverPort]) {
                if (tcp[serverPort].secure !== Boolean(secure)) {
                    throw new Error(`TCP port ${serverPort} is already registered with a different security mode.`);
                }
                if (Boolean(tcp[serverPort].raw) !== Boolean(settings.raw))
                    throw new Error(`TCP port ${serverPort} is already registered with a different listener mode.`);
                if (typeof onConnection === 'function') tcp.handlers.set(serverPort, { onConnection, proxy: settings.proxy !== false });
                return tcp[serverPort];
            }
            const raw = settings.raw === true;
            const listener = raw ? Net.createServer() : createListener(server, tcp, serverPort, Boolean(secure));
            if (typeof onConnection === 'function') tcp.handlers.set(serverPort, { onConnection, proxy: settings.proxy !== false });
            if (raw) {
                const emit = listener.emit;
                listener.emit = function (event, ...args) {
                    if (event === 'connection' && tcp.cordoned) { args[0].destroy(); return true; }
                    return emit.call(this, event, ...args);
                };
            }
            listener.port = serverPort;
            listener.secure = Boolean(secure);
            listener.raw = raw;
            tcp[serverPort] = listener;
            listener.on('listening', reportReadiness);
            listener.on('close', reportReadiness);
            listener.on('error', error => console.error(`[@cocreate/tcp] Listener on ${serverPort} failed:`, error.message));
            return listener;
        }
    };

    const reportReadiness = () => {
        const listeners = getNativeServers(tcp).filter(listener => !listener.raw && !listener.managedByDns);
        if (!listeners.length) return;
        const listening = listeners.every(listener => listener.listening);
        if (listening === tcp.reportedListening) return;
        // The first listener can open before the second during worker startup.
        if (!listening && tcp.reportedListening === undefined) return;
        tcp.reportedListening = listening;
        if (!isPrimary && isWorker && process.connected && server.send) {
            Promise.resolve(server.send({ execute: 'worker.listening', state: listening }))
                .catch(error => console.error('[@cocreate/tcp] Failed to report worker listener state:', error.message));
        }
    };
    if (isWorker && tcpConfig.enabled !== false) {
        const configured = new Map([
            [Number(ports.http ?? 80), false],
            [Number(ports.https ?? 443), true]
        ]);
        for (const [port, secure] of configured) tcp.createServer(port, secure);
    }
    const listeners = () => getNativeServers(tcp).filter(listener => !listener.raw && !listener.managedByDns);
    let pending = Promise.resolve();
    const serialize = action => {
        const next = pending.then(action);
        pending = next.catch(() => {});
        return next;
    };
    const start = () => serialize(async () => {
        if (!tcp.enabled) return;
        await Promise.all(listeners().map(listener => {
            if (listener.listening) return;
            return new Promise((resolve, reject) => {
                const onError = error => { listener.off('listening', onListening); reject(error); };
                const onListening = () => { listener.off('error', onError); resolve(); };
                listener.once('error', onError);
                listener.once('listening', onListening);
                try { listener.listen(listener.port, listener.options?.address || process.env.BIND_IP || server.bindIp || '0.0.0.0'); }
                catch (error) { listener.off('error', onError); listener.off('listening', onListening); reject(error); }
            });
        }));
    });
    const stop = () => serialize(() => Promise.all(listeners().filter(listener => listener.listening).map(listener =>
        new Promise((resolve, reject) => {
            listener.close(error => error ? reject(error) : resolve());
            server.emit?.('edgeListenerClosing', { listener });
        }))));
    const onCordon = ({ value }) => {
        tcp.cordoned = Boolean(value);
    };
    tcp.start = start;
    tcp.stop = stop;
    if (typeof server.on === 'function') {
        server.on('state.cordon', onCordon);
        server.on('server.ready', start);
    }
    (server.shutdownHandlers ??= new Set()).add(async () => {
        tcp.cordoned = true;
        server.off?.('state.cordon', onCordon);
        server.off?.('server.ready', start);
        await stop();
    });
    // Standalone callers without a composition lifecycle can start immediately.
    if (typeof server.on !== 'function' || (server.isWorker === undefined && server.isPrimary === undefined)) await start();
    return tcp;
}

function getNativeServers(registry) {
    return Object.entries(registry || {})
        .filter(([key, value]) => /^\d+$/.test(key) && value && typeof value.listen === 'function')
        .map(([, value]) => value);
}

export default { init };
