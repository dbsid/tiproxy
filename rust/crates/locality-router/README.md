# TiDB One locality router

`tiproxy-rs locality-router` routes MySQL transactions to TiDB One backends.
Configure each TLS connection independently. An unconfigured connection
keeps the previous plaintext behavior.

| Connection | Enable TLS | Require a client certificate |
| --- | --- | --- |
| MySQL client → router | Set `--frontend-tls-cert` and `--frontend-tls-key`. Add `--require-secure-transport` to reject plaintext logins. | Set `--frontend-tls-ca` to verify every client against that CA. This also rejects plaintext logins. |
| Router → TiDB SQL | Set `--backend-tls-ca`. This applies to first login, migration with a session token, and redial. | Configure TiDB to require client authentication and present the router's `--backend-tls-cert` and `--backend-tls-key`. |
| Router → TiDB status and PD | Set `--cluster-tls-ca` to use HTTPS for discovery, schema and Region lookups, and health checks. | Configure the services to require client authentication and set `--cluster-tls-cert` and `--cluster-tls-key`. |

Use PEM files. The router reads and validates the files before it starts
listening. Restart the router to load new files. The TLS version floor is
1.2. A configured outbound connection verifies the server chain against its
CA and checks the DNS name or IP address against the certificate SAN.
Include the addresses advertised through TiDB's `/info/all` in the appropriate
certificates. Keep seed addresses in `HOST:PORT` form. Failed TLS handshakes
end the connection without a plaintext retry.

## Example with mutual TLS on all three connections

```sh
tiproxy-rs locality-router \
  --listen 0.0.0.0:6000 --status 127.0.0.1:3080 \
  --tidb-status tidb1.example.com:10080,tidb2.example.com:10080 \
  --pd pd1.example.com:2379 \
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
