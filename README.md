# CoCreateTCP

CoCreateTCP (`@cocreate/tcp`) routes incoming TCP streams through an ordered, database-driven proxy policy. It can dispatch to the current worker, forward to another worker, or forward to another server without terminating TLS at the routing layer.

## Initialize

```js
import TCP from '@cocreate/tcp';

server.tcp = await TCP.init(server);
```

The module registers native TCP listeners for configured HTTP and HTTPS ports (80 and 443 by default) without choosing the process role. The consuming server owns initialization placement and calls `start()` and `stop()` as part of its lifecycle. Standalone callers without a lifecycle start immediately. Additional listeners can be registered with `server.tcp.createServer(port, secure, { onConnection, proxy, raw })`; raw listeners and handlers explicitly configured with `proxy: false` bypass destination selection.

## Configuration

Configuration precedence is built-in defaults, `server.config.get('tcp')`, then `server.config.query('tcp')`. TCP merges both sources and evaluates the combined configuration once for each incoming connection, after it has gathered any required SNI context. Dynamic configuration retrieval therefore occurs per connection.

The default policy is:

```js
{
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
    ]
}
```

Routed listeners require `server.config.get/query`, `server.evaluate`, and `server.db.execute`. The current server context must provide `id`, `organizationId`, and `host`; worker routing also uses `workerId` and `workerHttpsPort`.

Each proxy entry is a complete DB execution envelope. Queries and returned destinations are consumed lazily in order. The first query prefers the current server; the second supplies eligible servers. Custom policies can query other collections and supply their own filters and ordering. No separate destination cache is maintained.

## Evaluation context

For HTTPS, TCP inspects SNI only when a configured proxy expression references `$host`, `$organizationId`, or the corresponding `$payload.*` property. It restores all bytes consumed during inspection. Organization IDs come from `server.db.getOrganizationId({ host })`. A hostname-only policy avoids the organization lookup. Plaintext and unavailable SNI provide no connection context.

Use `$server.*` for server context and `$payload.*` or direct top-level references for connection context. A query without a resolved nonempty `organizationId` and `host` is skipped. Evaluate preserves native DB filter operators. In the installed Evaluate implementation, `$array` inside an object value remains unresolved; `$payload.array` works. TCP does not compensate for this Evaluate behavior.

## Destination handling

A destination identifies its server through `serverId` or `uuid`. Remote records also need a `host` whose DNS setup resolves the composed `<serverId>.<host>` name. A destination without a workerId targets the server's public listener; a destination with a workerId requires a valid `workerHttpsPort` and a secure connection. Current-worker destinations dispatch directly to the registered handler or matching HTTP server. Other local workers use loopback; remote destinations use the server ID and destination host as the hostname.

State owns proxy eligibility; TCP uses `server.state.isProxy` and cordon state when deciding whether local dispatch is safe. Connection attempts time out after five seconds; failures before establishment advance to the next destination. After establishment the original stream is piped in both directions without replay. Exhausted policies close the client socket.

Worker listener reachability and remote routing-loop prevention remain unverified. Forwarding to a peer's public listener can re-enter its routing policy; mutually forwarding or conflicting policies can therefore loop. This is a production-readiness blocker until destination handoff has a verified loop-free transport contract.

## Lifecycle

TCP exposes `start()`, `stop()`, and native listeners at `server.tcp[port]`. It subscribes to server readiness and cordon events, reports worker listener readiness, and registers a shutdown handler. Static `tcp.enabled: false` disables listener creation. DB execution is required for routed listeners; raw listeners and handlers with `proxy: false` bypass routing.

## Migration

Define routing with the ordered `tcp.proxy` array. Consumers that need organization context in a connection handler can use `server.db.getOrganizationId({ host })`; TCP does not retain socket-to-organization state.

## Validation status

TCP tests cover config evaluation, DB query ordering, TLS byte restoration and HTTP/2 pass-through, local dispatch, remote server forwarding, lifecycle restart, and resource cleanup. Remote worker forwarding, state transition races, routing-loop prevention, and performance comparisons remain unverified. Forwarding to a peer's public listener can re-enter its routing policy; mutually forwarding or conflicting policies can therefore loop. This is a production-readiness blocker until destination handoff has a verified loop-free transport contract.
