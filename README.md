# CoCreateTCP

CoCreateTCP (`@cocreate/tcp`) routes incoming TCP streams through an ordered, database-driven proxy policy. It can dispatch to the current worker, forward to another worker, or forward to another server without terminating TLS at the routing layer.

## Initialize

```js
import TCP from '@cocreate/tcp';

server.tcp = await TCP.init(server);
```

The module registers native TCP listeners for configured HTTP and HTTPS ports (80 and 443 by default) on worker processes. The server lifecycle starts and stops them. Standalone callers without a composition lifecycle start immediately. Additional listeners can be registered with `server.tcp.createServer(port, secure, options)`. Raw listeners and handlers explicitly configured with `proxy: false` bypass destination selection.

## Configuration

Configuration precedence is built-in defaults, `server.config.get('tcp')`, then `server.config.query('tcp')`. The merged configuration is passed to `server.evaluate({ executeAST: combined })` when available. Dynamic configuration is currently retrieved and evaluated per connection.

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

Each proxy entry is a complete DB execution envelope. Queries and returned destinations are consumed lazily in order. The first query prefers the current server; the second supplies eligible servers. Custom policies can query other collections and supply their own filters and ordering. No separate destination cache is maintained.

## Evaluation context

For HTTPS, TCP peeks at the ClientHello, restores consumed bytes, and resolves the visible SNI hostname through `server.db.getOrganization({ host })`. A successful lookup supplies `{ host, organizationId }` as the evaluation payload. If only the hostname is known, the payload contains only host; plaintext or unavailable SNI provides an empty payload.

Each query is cloned and evaluated again with this payload before DB execution. Use `$server.*` for server context and `$payload.*` or direct top-level references for connection context. Queries without resolved organizationId and host are skipped. Partial evaluation and array override behavior require integration validation with the installed Evaluate and Config versions.

## Destination handling

A destination identifies its server through `serverId` or `uuid`. A destination without a workerId targets the server's public listener; a destination with a workerId requires a valid workerHttpsPort and a secure connection. Current-worker destinations dispatch directly to the registered handler or matching HTTP server. Other local workers use localhost; remote destinations use the server ID and destination host as the hostname.

The effective local proxy role is `server.isProxy === true || (server.isProxy !== false && server.state?.isProxy)`. Local destinations are rejected when the server must proxy. Cordon prevents direct local dispatch. Connection attempts time out after five seconds; failures before establishment advance to the next destination. After establishment the original stream is piped in both directions without replay. Exhausted policies close the client socket.

Worker listener reachability and remote routing-loop prevention must be verified before production deployment.

## Lifecycle

TCP exposes `start()`, `stop()`, and native listeners at `server.tcp[port]`. It subscribes to server readiness and cordon events, reports worker listener readiness, and registers a shutdown handler. Static `tcp.enabled: false` disables listener creation. Standalone callers without DB execution retain local dispatch when not required to proxy.

## Migration

Replace legacy `tcp.affinity` and `tcp.filter` settings with the ordered `tcp.proxy` array. The former `organizationBySocket` WeakMap and `inspectOrganizationAffinity` helper are removed. Consumers needing organization context should resolve it through the existing organization lookup rather than depend on the removed affinity state.

## Validation status

The query-based refactor requires local regression and performance validation, including partial evaluation, configuration overrides, TLS byte preservation, worker routing, state transitions, loop prevention, and compatibility with existing consumers. The staged implementation is not yet production-validated.
