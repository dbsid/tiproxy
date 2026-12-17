# TiDB One locality router

`tiproxy-rs locality-router` routes MySQL transactions to TiDB One backends.
Configure each TLS connection independently. An unconfigured connection
keeps the previous plaintext behavior.

| Connection | Enable TLS | Require a client certificate |
| --- | --- | --- |
| MySQL client → router | Set `--frontend-tls-cert` and `--frontend-tls-key`. Add `--require-secure-transport` to reject plaintext logins. | Set `--frontend-tls-ca` to verify every client against that CA. This also rejects plaintext logins. |
| Router → TiDB SQL | Set `--backend-tls-ca` to encrypt all backend connections. Add `--backend-tls-mode follow-client` to match each client's transport. | Configure TiDB to require client authentication and present the router's `--backend-tls-cert` and `--backend-tls-key`. |
| Router → TiDB status and PD | Set `--cluster-tls-ca` to use HTTPS for discovery, schema and Region lookups, and health checks. | Configure the services to require client authentication and set `--cluster-tls-cert` and `--cluster-tls-key`. |

Use PEM files. The router reads and validates the files before it starts
listening. Restart the router to load new files. The TLS version floor is
1.2. A configured outbound connection verifies the server chain against its
CA and checks the DNS name or IP address against the certificate SAN.
Include the addresses advertised through TiDB's `/info/all` in the appropriate
certificates. Failed TLS handshakes end the connection without a plaintext retry.

## Transaction routing

The router forwards standalone `BEGIN`, `START TRANSACTION`, `COMMIT` and
`ROLLBACK` commands to TiDB, including prepared executions and empty
transactions. The client receives TiDB's response to each command. Wait for
a successful transaction start before sending dependent statements. If a
client sends separate commands in advance, a failed `BEGIN` does not cancel
those commands.

A standalone `BEGIN` runs on the current backend so TiDB can establish the
snapshot immediately. While TiDB reports an open transaction, all commands
stay on that backend, including batches of prepared DML. Autocommit commands
and a single multi-statement `COM_QUERY` such as
`BEGIN; INSERT INTO t (id) VALUES (1); COMMIT` can still use the first
table's routing key to choose a backend before execution.

The legacy `--no-pipeline-begin` flag is accepted and has no effect.
The router no longer emits the `tiproxy_locality_begin_total` series for deferred starts.

## Prepared statements

TiDB restores binary and named statements through `SHOW SESSION_STATES` and
`SET SESSION_STATES`. An unqualified reference to `t` prepared in database
`a` still targets `a.t` after `USE b` and a backend switch. The router keeps
the client's statement IDs and uses the database at prepare time as a
routing hint. TiDB supplies the binding for execution.

A warm connection can be reused if it has every live statement and the
current session state. A full migration transfers all prepared statements,
so it can cost more for sessions with many statements. If the source omits
a live statement or the target rejects the state, the session stays on
the source. The `tiproxy_locality_lazy_prepare_total` series is retired.

## Backend transport

| `--backend-tls-mode` | Plaintext client | TLS client | Required settings |
| --- | --- | --- | --- |
| `disabled` | Plaintext | Plaintext | Omit all backend TLS files. |
| `required` | TLS | TLS | Backend CA |
| `follow-client` | Plaintext | TLS | Backend CA and frontend certificate and key |

Omitting the mode preserves the old behavior. A backend CA selects `required`
and no backend TLS files selects `disabled`. With `follow-client`, the router
uses the actual frontend handshake to select the transport for every login,
session-token migration and redial in the session. To allow both client types,
omit `--require-secure-transport` and `--frontend-tls-ca`, and configure TiDB
and the relevant SQL accounts to allow plaintext logins.

## Discovery and startup

Both `--pd` and `--tidb-status` accept comma-separated `host:port` seeds and
HTTP(S) origins. Bare seeds use HTTPS when `--cluster-tls-ca` is set. Explicit
schemes must agree with that setting. URLs accept an optional trailing slash
and default to port 443 for HTTPS or 80 for HTTP. Use brackets for IPv6.
Credentials, non-root paths, queries and fragments are rejected.

Before binding either listener the router probes all PD seeds concurrently
with a one-Region scan of `/pd/api/v1/regions/key`. One valid response is
sufficient. Each round allows three seconds for network I/O. If every seed
fails, the router waits one second and retries once, then exits with the
endpoint errors. Routing prefers the last working PD and tries the others
on failure.

## Example with mutual TLS on all three connections

```sh
tiproxy-rs locality-router \
  --listen 0.0.0.0:6000 --status 127.0.0.1:3080 \
  --tidb-status tidb1.example.com:10080,tidb2.example.com:10080 \
  --pd https://pd1.example.com:2379,https://pd2.example.com:2379 \
  --frontend-tls-cert router.pem --frontend-tls-key router-key.pem \
  --frontend-tls-ca client-ca.pem --require-secure-transport \
  --backend-tls-ca sql-ca.pem \
  --backend-tls-cert sql-client.pem --backend-tls-key sql-client-key.pem \
  --cluster-tls-ca cluster-ca.pem \
  --cluster-tls-cert cluster-client.pem --cluster-tls-key cluster-client-key.pem
```

Connect a MySQL client with certificate and hostname checks enabled.

```sh
mysql --host router.example.com --port 6000 --user app --password \
  --ssl-mode=VERIFY_IDENTITY --ssl-ca=router-ca.pem \
  --ssl-cert=app.pem --ssl-key=app-key.pem
```

The router terminates client TLS. TiDB sees the router's backend identity,
so a TiDB account restricted by certificate subject or issuer must allow
that identity. TiDB's session-token signing keys serve a separate purpose
and remain necessary for migration. The router's own optional `--status`
listener serves HTTP, including the drain API. Bind it to a trusted management
interface or loopback.
