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

A standalone `BEGIN` runs on the current backend, so TiDB takes the snapshot
and reports any error when `BEGIN` runs, as it does without the router. The
first statement of the transaction then chooses the backend. If its table is
served elsewhere, the router moves the empty transaction there with the same
start TS:

1. TiDB reports the start TS of each `BEGIN` to the router in the OK packet.
   It does so only for connections where the router sets
   `tidb_one_txn_handoff = ON`. The client receives the normal OK packet.
2. On the target backend the router sends
   `SET SESSION tidb_one_txn_start_ts = <start TS>`, the same kind of `BEGIN`,
   and the statement in one write. While a start TS is armed TiDB rejects
   every statement except that `BEGIN`, so the statement cannot run outside
   the transaction.
3. The router rolls back the empty transaction on the source backend.

A warm target takes the transaction without an extra round trip. A target
that needs the session states costs one more round trip: the empty transaction
on the source is rolled back first, because TiDB refuses
`SHOW SESSION_STATES` in an open transaction. If the move fails the statement
runs on the source, in the transaction that `BEGIN` started there. If the
source transaction was already rolled back, the router starts it again there
with the same start TS. If that also fails, the router closes the client
connection instead of running the statement outside its transaction.

Only a standalone `BEGIN`, `BEGIN PESSIMISTIC`, `BEGIN OPTIMISTIC`,
`START TRANSACTION`, `START TRANSACTION READ WRITE` or
`START TRANSACTION WITH CONSISTENT SNAPSHOT` moves, followed by a single
`SELECT`, `INSERT`, `UPDATE` or `DELETE` statement. Read-only and stale-read
transactions, causal-consistency transactions, multi-statement queries, and
statements that depend on the previous result stay on the source backend. After
the first statement every command stays on the backend of the transaction,
including batches of prepared DML.
Autocommit commands and a single multi-statement `COM_QUERY` such as
`BEGIN; INSERT INTO t (id) VALUES (1); COMMIT` use the first table's routing
key to choose a backend before execution.

Use `--no-txn-handoff` to keep every explicit transaction on the backend where
`BEGIN` ran. `tiproxy_locality_txn_handoff_total{result="ok|failed"}` counts
moves. The legacy `--no-pipeline-begin` flag is accepted and has no effect.
The router no longer emits the `tiproxy_locality_begin_total` series.

## Prepared statements

TiDB restores binary and named statements through `SHOW SESSION_STATES` and
`SET SESSION_STATES`. An unqualified reference to `t` prepared in database
`a` still targets `a.t` after `USE b` and a backend switch. The router keeps
the client's statement IDs and uses the database at prepare time as a
routing hint. TiDB supplies the binding for execution.

A warm connection can be reused if it has the current session state. If it
lacks statements that were prepared under that same session state, the
router prepares them there by their SQL, in one write, instead of migrating
the session (`tiproxy_locality_lazy_prepare_total`). Any change to the
current database or other session state makes the connection fall behind,
so such a statement always resolves names as it did when it was prepared. A
full migration transfers all prepared statements, so it can cost more for
sessions with many statements.

If a switch fails, for example because the target rejects the session state
of a statement whose table was dropped, the session stays on the source. It
does not try that backend again for one second, doubling the wait up to 30
seconds while switches keep failing
(`tiproxy_locality_switch_skipped_total{reason="backoff"}`). A rejected
session state does not cause a redial.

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
