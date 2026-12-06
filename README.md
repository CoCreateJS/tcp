# CoCreateTCP

CoCreateTCP (`@cocreate/tcp`) provides independent TCP listeners for routing incoming HTTP and HTTPS streams to local application servers or remote CoCreate servers. It supports bidirectional raw stream proxying, per-connection configuration, listener lifecycle control, readiness reporting, and optional TLS SNI organization lookup. It does not terminate TLS on the public HTTPS socket.

## Install and initialize

```sh
npm install @cocreate/tcp
```

Initialize it in the process that should accept edge connections:

```js
import HTTP from '@cocreate/http';
import TCP from '@cocreate/tcp';

server.http = await HTTP.init(server);
server.tcp = await TCP.init(server);
server.tcp[80].listen(80, process.env.BIND_IP || '0.0.0.0');
server.tcp[443].listen(443, process.env.BIND_IP || '0.0.0.0');
```

`TCP.init` always exposes the `server.tcp` registry. Unless
`server.config.get('tcp').enabled` is `false`, it also registers the configured
HTTP and HTTPS listeners at `server.tcp[port]`. Additional listeners can be
created with `server.tcp.createServer(port)`; creation does not bind the port.
Each returned value is the native `node:net` server.

`init` creates and registers unbound native TCP listeners for configured ports unless `tcp.enabled` is `false`. Disabling default listeners does not hide the module or disable its `createServer()` API. The consuming server starts and stops registered instances as part of its worker lifecycle. The consuming application chooses which processes initialize TCP. CoCreateTCP has no process-role restriction.

## Server interface

Required properties and methods:

- `config.get('tcp')` returns the static TCP configuration.
- `config.query('tcp')` asynchronously returns dynamic TCP configuration overlays.
- `http[port]` is the matching native HTTP or HTTPS server instance. It must exist before the TCP listener accepts connections.
- `db.execute(request)` reads the `servers` array when proxying is enabled and active.
- `isProxy`, `state.isProxy`, `id`, `organizationId`, and `host` provide local proxy policy and server identity/context. `isProxy` may be omitted; it defaults to enabled.

Optional properties:

- `db.getOrganization({ host })` resolves an organization for SNI affinity.
- `state.isCordon`, `state.isDraining`, and `state.isShuttingDown` prevent startup listening while unavailable.
- `send(payload)` reports listener readiness to a parent process when `process.connected` is true.

## Configuration

Static settings come from `server.config.get('tcp')`. If `server.isProxy` was not set by the host, TCP initializes it from the shared `isProxy` setting. Dynamic records come from `server.config.query('tcp')` and are merged for each accepted connection. Dotted keys are expanded by CoCreate's `dotNotationToObject` helper.

| Option | Default | Behavior |
| --- | --- | --- |
| `enabled` | `true` | Set to `false` to skip automatic HTTP/HTTPS listener creation while keeping `server.tcp` and `createServer()` available. |
| `affinity` | `null` | Set to `"organization"` to inspect HTTPS ClientHello SNI and look up its organization on the local server. |
| `filter.query` | `{ "primary.status": "running" }` | Query used to find possible remote servers while proxying. |
| `filter.sort` | `[{ key: "uuid", direction: "asc" }]` | Stable destination order; the first reachable peer is used. |
| `filter.limit` | `0` | CoCreateDB query limit. |
| `ports.http` | `80` | Public HTTP TCP listener port from `server.config.get('ports')`. |
| `ports.https` | `443` | Public HTTPS TCP listener port from `server.config.get('ports')`. |
| `BIND_IP` | `0.0.0.0` | Address used for public TCP listeners. |

Peer connection attempts have a 5 second timeout. ClientHello inspection has a 5 second timeout and reads at most 64 KiB.

## Forwarding and proxying

In local mode, each accepted socket is emitted to `server.http[port]`; the original stream is preserved. CoCreateTCP does not parse HTTP requests. The matching HTTPS server performs its configured TLS and SNI handling.

When both `server.isProxy !== false` and `server.state.isProxy` are true, TCP reads eligible server records using the configured filter. It skips the current server and peers marked `state.isDNS` or `state.isProxy`, then tries remaining peers in query order. Bytes flow in both directions after connection, and failed connections advance to the next peer. If no peer connects, the client socket is closed.

`server.isProxy` is the static capability switch; `server.state.isProxy` is the runtime mode. Setting the static value to `false` disables peer proxying and skips organization-affinity inspection even if runtime state is true.

For `affinity: "organization"`, CoCreateTCP peeks at the TLS ClientHello SNI on locally served HTTPS connections, restores all bytes to the socket, and stores a successful `{ host, organizationId }` lookup in `server.tcp.organizationBySocket`. Peer-forwarding sockets bypass this lookup. The current destination selection is based on the configured server query and sort order; the organization record is exposed as per-socket context and is not itself used to choose a peer. SNI is unavailable for plaintext TCP, TLS without a visible SNI, and encrypted ClientHello extensions.

## Lifecycle and readiness

The returned `server.tcp` registry exposes `createServer(port)` and each native listener at `server.tcp[port]`. Creation does not start listening. The consumer calls each instance's native `listen()` and `close()` methods; calling `listen()` again after close restores that listener.

When all configured listeners become active or inactive, the module reports `{ execute: 'worker.listening', state: true|false }` through `server.send` when connected. Cordon, drain, restoration, and shutdown policy belong to the consuming application and operate on each native instance.

## Standalone and clustered usage

For a standalone process, initialize HTTP first, then initialize TCP. The server lifecycle iterates configured ports and calls `server.tcp[port].listen(port, bindAddress)`. CoCreateServer uses `server.isWorker` to choose processes, including the single-process zero-worker mode where the primary also has worker responsibilities. Cluster lifecycle handlers operate on each native instance in `server.tcp` or, when TCP is disabled, `server.http`.
