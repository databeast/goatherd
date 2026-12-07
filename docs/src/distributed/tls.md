# TLS credentials

Embedded-credential binaries versus explicit PEM files, and handling binaries that contain private keys.

All coordinator connections use mutual TLS (minimum TLS 1.2; goatherd binaries negotiate 1.3 with each other). The coordinator and every client need a certificate and private key. Each side must trust the certificate authority (CA) that signed the other side's certificate. The coordinator certificate must include the name or IP address that clients connect to.

## Embedded credentials

The binaries from [`make deploy`](deployment.md) carry their credentials inside the executable: a CA certificate, a certificate and a private key. Build-time linker flags store these values, and the program decodes them at startup. When none of the three TLS flags is given, `mapper`, `mapper reports`, `mapper inventory` and `collector` use the embedded identity. A binary built with `make build` or `make static` has none, and fails with an error that says the three TLS flags are required.

Each embedded binary has one role, `server` or `client`, and rejects use in the other role.

## Explicit PEM files

Any goatherd binary, including the embedded-credential ones, can use PEM files instead. Supply all three flags together:

| Flag | Content |
|---|---|
| `--tls-cert` | PEM certificate |
| `--tls-key` | PEM private key |
| `--tls-ca` | PEM CA certificate used to verify the peer |

Supplying one or two of the flags is an error. Supplying all three overrides any embedded credentials.

```sh
# Coordinator
goatherd mapper --listen 0.0.0.0:8432 \
  --tls-cert server.pem --tls-key server-key.pem --tls-ca client-ca.pem

# Sensor
goatherd collector --coordinator coordinator.example:8432 \
  --capture-point recorder-1 --interface eth0 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem

# Reports and inventory
goatherd mapper reports --coordinator coordinator.example:8432 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem
goatherd mapper inventory --coordinator coordinator.example:8432 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem
```

You issue and manage these files yourself. The server certificate needs the server-authentication usage and must list the coordinator's DNS name or IP address as a subject alternative name. Client certificates need the client-authentication usage. The `--tls-ca` file on the coordinator is the CA that signs client certificates, and on a client it is the CA that signed the coordinator certificate.

PEM files suit longer-lived deployments, per-host credentials, and credentials issued by your own CA.

## Cautions

- **The binaries are secrets.** The coordinator and sensor binaries embed private keys, and anyone who can read an executable can extract its key. Using the sensor key, a holder can connect as a client and read reports and inventory. Using the coordinator key, a holder can impersonate the coordinator to sensors that trust the deployment CA.
- **Restrict access.** The build sets mode 700 on the binaries and on `build/deployment`. Keep that restriction when you copy them, and limit who can read, copy or execute them. Do not commit them, put them in images or artifact stores that others can read, or send them over unprotected channels.
- **One client key for all sensors.** Sensors from one deployment share a client identity. Compromise of one sensor binary compromises that identity for all of them. Rebuild the deployment to replace it.
- **Any certificate from the CA is accepted.** The coordinator trusts any client certificate that the configured CA signed. There is no per-client authorization. With explicit PEM files, keep the CA from issuing certificates to parties you do not want connecting. See [Security model and limitations](security.md).
- **Credentials expire.** See [Credential lifetime](deployment.md#credential-lifetime). The CA key is discarded after the build, so no more identities can be issued for the same deployment.
- **`CAP_NET_RAW` compounds the exposure.** See [Capture privileges](security.md#capture-privileges).

What else a recovered binary reveals, beyond the key, is listed in [Operational footprint](../footprint.md#what-a-deployment-binary-reveals).
