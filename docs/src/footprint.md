# Operational footprint

What each mode transmits, what it exposes on the capture host, what a deployment binary reveals if recovered, and measured resource use.

## Summary

| Mode | Transmits on the monitored network | Needs privilege | Writes to disk |
|---|---|---|---|
| `standalone --pcap` | Nothing | No | Nothing. The report goes to standard output. |
| `standalone --interface` | Nothing | `CAP_NET_RAW` or root | Nothing |
| `collector` | Nothing on the capture side. A DNS lookup and one TLS connection to the coordinator, over whichever interface routes to it. | `CAP_NET_RAW` or root for live capture | Nothing |
| `mapper` (coordinator) | Nothing. It only accepts connections on `--listen`. | No | Nothing. State is in memory; the shutdown dump goes to standard output. |

No mode sends probes, ARP requests or any other frame onto the capture interface.

## Live capture

Live capture opens a libpcap handle in promiscuous mode with a 65535-byte snaplen and a one-second read timeout. No BPF filter is applied, so every frame the interface delivers is decoded.

On the capture host it is visible as:

- the `PROMISC` flag on the interface (`ip link`) and the kernel's "entered promiscuous mode" log line;
- the process and its arguments, including `--interface` and, for a collector, `--coordinator` and `--capture-point`;
- a `cap_net_raw` file capability on the binary, if it was granted that way (`getcap`);
- the line `Capturing on <interface>; interrupt to produce a report.` on standard error, for `standalone`.

`standalone` produces its report only when it receives SIGINT or SIGTERM. There is no interim output. A crash or SIGKILL loses everything observed. A collector also flushes and closes its stream on SIGINT or SIGTERM. Observations still in its batch are lost on SIGKILL.

## Collector to coordinator

- **Name resolution.** The collector resolves `--coordinator` through gRPC's DNS resolver. The static and deployment builds use Go's own resolver (`/etc/hosts`, then the servers in `/etc/resolv.conf`). Passing an IP address avoids the lookup, but the deployment's server certificate must then have been issued for that IP (`COORDINATOR_HOST`).
- **Connection.** One TCP connection to the coordinator port carries a single long-lived gRPC (HTTP/2) stream for the whole capture. No keepalive options are set, so gRPC defaults apply. A failed stream is not retried.
- **Traffic pattern.** Batches go out when 1024 distinct entries are pending, and at least every five seconds with a capture-quality snapshot. See [Batching](distributed/overview.md#batching).
- **TLS.** Both ends are Go with TLS 1.2 as the minimum, so a goatherd collector and coordinator negotiate TLS 1.3, under which certificates are encrypted. A peer that forces TLS 1.2 would see the certificates in clear.
- **Self-capture.** The capture has no filter. If the coordinator connection leaves through the capture interface, the collector observes its own traffic and analyses it like any other. The sensor host's address then appears as a source. Route coordinator traffic over a separate management interface.

## What a deployment binary reveals

A binary built by `make deploy` is a static, unstripped Go executable. It is identifiable whatever its file name:

- The Go symbol table, the module path `github.com/databeast/goatherd` and every command's help text are readable with `strings`.
- The CA certificate, the role's certificate and its private key are stored as base64 PEM in plain linker strings.
- **Coordinator binary.** Its server certificate names the coordinator: the DNS name or IP address given as `COORDINATOR_HOST`.
- **Sensor binary.** It holds the shared client certificate, which has no subject name, and the CA certificate. It does not contain the coordinator address. That appears only on the collector's command line.
- **Both.** The CA's common name is `goatherd deployment CA`. Certificates are ECDSA P-256, valid from one hour before the build to 30 days after it.

Handling rules for these binaries are in [TLS credentials](distributed/tls.md#cautions).

## Resource use

Measured with `standalone --pcap` on one workstation:

| Capture | File size | Packets | Distinct sources | Wall time | Peak RSS |
|---|---|---|---|---|---|
| `hierarchy-traffic-dense` | 0.3 MB | 3,692 | 640 | 0.04 s | 29 MB |
| `hierarchy-traffic-full` | 65 MB | 856,081 | 285,360 | 6.2 s (1.6 s reading) | 527 MB |

Memory grows with the number of distinct (source MAC, destination MAC, source IP, destination IP, TTL, SYN) tuples, not with packet count. In these fixtures every source talks to one destination. Real traffic with many destinations per source produces more tuples per source, and more memory.

A coordinator holds the same aggregated state for every capture point, with no cap and no expiry, and builds each report or inventory in memory before streaming it. See [Security model and limitations](distributed/security.md#current-limitations).
