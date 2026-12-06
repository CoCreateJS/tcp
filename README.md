# CoCreateTCP

CoCreateTCP (`@cocreate/tcp`) provides independent TCP listeners for routing incoming HTTP and HTTPS streams to local application servers or remote CoCreate servers. It supports bidirectional raw stream proxying, per-connection configuration, listener lifecycle control, readiness reporting, and optional TLS SNI organization lookup. It does not terminate TLS on the public HTTPS socket.

## Install and initialize

```sh
npm install @cocreate/tcp
```

Initialize it in the process that should accept edge connections:

```js
import TCP from '@cocreate/tcp';

server.tcp = await TCP.init(server);
```

`init` creates the public listeners and starts them when local HTTP and HTTPS application servers are available, unless the server is cordoned, draining, or shutting down. If those application servers are created later, `init` returns the listener controls unbound; call `server.tcp.listen()` after they are ready. The consuming application chooses which processes initialize TCP. CoCreateTCP has no process-role restriction.

## Server interface

Required properties and methods:

- `config.get('tcp')` returns the static TCP configuration.
- `config.query('tcp')` asynchronously returns dynamic TCP configuration overlays.
- `http` and `https` are Node HTTP/S server instances that accept sockets through their `connection` event. They must exist before listeners bind; CoCreateTCP can be initialized before they are assigned.
- `db.execute(request)` reads the `servers` array when proxying is enabled and active.
- `isProxy`, `state.isProxy`, `id`, `organizationId`, and `host` provide local proxy policy and server identity/context. `isProxy` may be omitted; it defaults to enabled.

Optional properties:

- `db.getOrganization({ host })` resolves an organization for SNI affinity.
- `state.isCordon`, `state.isDraining`, and `state.isShuttingDown` prevent startup listening while unavailable.
- `send(payload)` reports listener readiness to a parent process when `process.connected` is true.

## Configuration

Static settings come from `server.config.get('tcp')`. Dynamic records come from `server.config.query('tcp')` and are merged for each accepted connection. Dotted keys are expanded by CoCreate's `dotNotationToObject` helper.

| Option | Default | Behavior |
| --- | --- | --- |
| `affinity` | `null` | Set to `"organization"` to inspect HTTPS ClientHello SNI and look up its organization on the local server. |
| `filter.query` | `{ "primary.status": "running" }` | Query used to find possible remote servers while proxying. |
| `filter.sort` | `[{ key: "uuid", direction: "asc" }]` | Stable destination order; the first reachable peer is used. |
| `filter.limit` | `0` | CoCreateDB query limit. |
| `ports.http` | `80` | Public HTTP TCP listener port from `server.config.get('ports')`. |
| `ports.https` | `443` | Public HTTPS TCP listener port from `server.config.get('ports')`. |
| `BIND_IP` | `0.0.0.0` | Address used for both public TCP listeners. |

Peer connection attempts have a 5 second timeout. ClientHello inspection has a 5 second timeout and reads at most 64 KiB.

## Forwarding and proxying

In local mode, accepted HTTP sockets are emitted to `server.http` and HTTPS sockets to `server.https`; the original stream is preserved. CoCreateTCP does not parse HTTP requests. The local HTTPS server performs its configured TLS handling.

When both `server.isProxy !== false` and `server.state.isProxy` are true, TCP reads eligible server records using the configured filter. It skips the current server and peers marked `state.isDNS` or `state.isProxy`, then tries remaining peers in query order. Bytes flow in both directions after connection, and failed connections advance to the next peer. If no peer connects, the client socket is closed.

`server.isProxy` is the static capability switch; `server.state.isProxy` is the runtime mode. Setting the static value to `false` disables peer proxying and skips organization-affinity inspection even if runtime state is true.

For `affinity: "organization"`, CoCreateTCP peeks at the TLS ClientHello SNI on locally served HTTPS connections, restores all bytes to the socket, and stores a successful `{ host, organizationId }` lookup in `server.tcp.organizationBySocket`. Peer-forwarding sockets bypass this lookup. The current destination selection is based on the configured server query and sort order; the organization record is exposed as per-socket context and is not itself used to choose a peer. SNI is unavailable for plaintext TCP, TLS without a visible SNI, and encrypted ClientHello extensions.

## Lifecycle and readiness

The returned `server.tcp` object exposes `http`, `https`, `listen()`, and `close()`, plus static configuration and affinity context. `listen()` requires both local application servers, opens either listener if needed, and resolves when both are listening. `close()` closes the listeners. It is safe to call `listen()` after a close to restore service.

When both listeners become active or inactive, the module reports `{ execute: 'worker.listening', state: true|false }` through `server.send` when connected. Cordon, drain, restoration, and shutdown policy belong to the consuming application; call `server.tcp.close()` and `server.tcp.listen()` from those lifecycle hooks.

## Standalone and clustered usage

For a standalone process, initialize the local HTTP and HTTPS servers first, then call `TCP.init(server)`. If TCP initializes first, assign both application servers and call `server.tcp.listen()` when they are ready. CoCreateServer initializes TCP in its worker setup immediately after DNS; Cluster later creates the local HTTP and HTTPS application servers and calls `server.tcp.listen()` to bind the already-created TCP listeners. CoCreateServer uses `server.isWorker` to choose processes, including the single-process zero-worker mode where the primary also has worker responsibilities. Cluster lifecycle handlers operate on the same `server.tcp` object.
