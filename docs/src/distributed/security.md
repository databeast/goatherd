# Security model and limitations

What the coordinator's mutual TLS protects, who it trusts, and what it does not protect against.

## What mutual TLS provides

Every connection between a collector, or a `mapper reports` or `mapper inventory` client, and the coordinator uses mutual TLS with a minimum of TLS 1.2. Between goatherd binaries, TLS 1.3 is negotiated, so certificates are not sent in clear.

- The coordinator requires a client certificate and verifies it against the CA it was configured with. A client without a certificate signed by that CA is rejected.
- The client verifies the coordinator's certificate against its own configured CA. The coordinator certificate must include the host name or IP address the client connects to, so set `COORDINATOR_HOST` (or the certificate's names) to the exact name the sensors use.
- Traffic between the two sides is encrypted, so observations, reports and the inventory are not readable on the network path.

The same configuration applies whether credentials come from the PEM flags (`--tls-cert`, `--tls-key`, `--tls-ca`) or from a binary built by `make deploy`. See [TLS credentials](tls.md) and [Deployment](deployment.md).

By default the coordinator listens on `127.0.0.1:8432`. It accepts remote connections only when you set `--listen` to a reachable address such as `0.0.0.0:8432`.

## Trust model

The coordinator trusts every client certificate signed by its configured CA. It does not look at who the certificate was issued to.

- A valid certificate lets its holder submit observations under any capture point name that is not yet registered.
- The same certificate lets its holder retrieve reports and the address inventory for all capture points.
- Collectors and report readers are not distinguished. A certificate used by a sensor can also run `mapper reports` and `mapper inventory`.

Use a dedicated CA for this deployment, and issue certificates from it only to parties you are willing to give full access. A CA that also signs unrelated certificates extends that access to their holders.

In a `make deploy` build, each deployment generates a new CA, and the CA key is not retained. Both binaries embed their certificate, private key and the CA certificate. All sensors share one client identity, so the coordinator cannot tell sensors apart by certificate, and one copied sensor binary gives the same access as any other. Credentials expire as described in [Credential lifetime](deployment.md#credential-lifetime).

## Current limitations

The coordinator does not currently provide the following.

- **Per-client authorization.** Any client the CA signed can submit observations and read every report. There are no roles, no per-capture-point permissions and no way to revoke one client short of replacing the CA.
- **Persistence.** All state is in memory, and a restart discards it. See [Lifetime of evidence](lifecycle.md#lifetime-of-evidence).
- **Retries.** A failed collector stream is not retried and cannot resume under the same name. See [Lifecycle](lifecycle.md).
- **Bounded observation storage.** The coordinator does not cap the evidence it stores for a capture point. Memory grows with the number of distinct addresses and flows observed. Reports and the inventory are also assembled in coordinator memory before they are streamed, so large captures can use a lot of memory. A client with a valid certificate can therefore exhaust coordinator memory, accidentally or deliberately.

## Protect the credentials

- **Binaries from `make deploy` contain private keys.** See the [TLS cautions](tls.md#cautions). Because the sensor identity is shared, the loss of one sensor binary compromises every sensor and gives access to all reports.
- **PEM files hold keys too.** Keep `--tls-key` files readable only by the account that runs the process, and keep CA private keys off the coordinator and sensors.
- **The output directory of `make deploy` is private and must not already exist.** This prevents replacing another deployment by accident. Remove an old deployment before building again.

## Capture privileges

The scope of `CAP_NET_RAW` is described in [Live capture](../getting-started/live-capture.md#scope-of-cap_net_raw). On a sensor it compounds the credential exposure: a sensor binary that has both an embedded private key and `CAP_NET_RAW` lets anyone who can run it capture traffic on that host and authenticate to the coordinator.

## Practical guidance

- Run the coordinator on a trusted host and limit network access to its port with a firewall to the sensor and operator addresses.
- Use a dedicated CA for each deployment, and discard it when the deployment ends.
- Keep deployment binaries and key files out of shared locations.
- Treat reports and inventories as sensitive. They list observed addresses and MAC addresses of the monitored network.
- Do not rely on a coordinator restart to clear access. Replace the credentials to remove a client.
