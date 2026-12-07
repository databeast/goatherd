# Capture modes

Span and server modes, how detection chooses between them, forcing a mode, and excluding the local segment from a server capture.

goatherd analyzes a capture in one of two modes. The mode decides which frames count as evidence about the network.

| Mode | Where the capture was taken | Which traffic is analyzed |
|---|---|---|
| `span` | A link carrying many hosts' traffic toward an upstream gateway. See [Capture points](capture-points.md). | Traffic forwarded through the selected upstream MAC, excluding packets addressed to that gateway's own ARP addresses. |
| `server` | On a server that only sees clients connecting to itself. | Traffic addressed to the capture host from remote clients. |

By default goatherd detects the mode from the capture. `--span` and `--server` set it explicitly.

## Detection

Detection uses only frame contents, so it works on a pcap file as well as on a live capture. goatherd takes the MAC address that receives the most TCP SYN packets and measures these signals for it:

- **SYNs are concentrated.** At least 3 distinct source addresses sent SYNs to this MAC, and at least 95% of those SYNs went to at most 4 destination addresses. A server receives connection attempts on its own few addresses.
- **The receiver originates its own frames.** The frames this MAC sends come from those same destination addresses (or its ARP addresses) at zero prior hops, for at least 90% of the frames it sent. A server's frames are its own. A gateway's frames are forwarded and arrive with prior hops.

The result:

| Evidence | Detected mode |
|---|---|
| SYNs concentrated and the receiver originates its own frames | `server` |
| SYNs concentrated but the receiver sent no frames at all | `span`, with a note |
| Anything else | `span` |

Concentration alone also fits a span link whose clients all reach one remote service, so it is not enough to select server mode. When SYNs are concentrated but the capture contains no frames from the receiver, goatherd reports `span` and adds a note naming the addresses. The note suggests `--server` if the capture was taken on that host. That case is common when a capture only holds one direction of the traffic.

## Setting the mode

```sh
goatherd standalone --pcap capture.pcap --server
goatherd standalone --pcap capture.pcap --span
```

`--server` and `--span` cannot be given together, even as `=false`. With neither set to true, the mode is detected.

The same flags exist on `collector`, where the mode is sent to the coordinator with the capture point registration. The coordinator accepts only `span`, `server` or an empty value (detect).

## Server mode and the upstream MAC

In server mode `--upstream-mac` names the capture host's own MAC address, not a gateway's. Without it goatherd uses the MAC it observed receiving the SYNs.

goatherd also finds the gateway that delivers remote clients to the host. It picks the MAC that delivers the most distinct source addresses, because a router fronts many sources and a local client only one. This appears as `gateway_mac` in the report.

## Excluding the local segment with `--local-subnet`

A server also sees clients on its own segment. Their sources say nothing about the network beyond the server, so goatherd skips them. It does so in two ways:

1. Any source inside a subnet you pass with `--local-subnet`.
2. Any source delivered by a MAC other than the gateway with no evidence of a prior hop.

Pass `--local-subnet` when the second rule is not enough, for example when you know the host's own segment:

```sh
goatherd standalone --pcap capture.pcap --server \
  --local-subnet 192.0.2.0/24 --local-subnet 198.51.100.0/25
```

The flag is repeatable, or takes a comma-separated list. Rules:

- Each value must be an IPv4 prefix in CIDR form. Anything else fails with `invalid IPv4 local subnet`. Host bits are cleared, so `192.0.2.7/24` is stored as `192.0.2.0/24`.
- It applies only to server captures. With `--span` it fails with `--local-subnet applies only to server captures`.
- Without `--span` or `--server`, the flag is accepted. If detection then selects span mode, the subnets are silently ignored and `local_subnets` is absent from the report. Scripts that depend on the exclusion should pass `--server`.

## Diagnosing the mode

Every report carries a `capture_mode` object with `mode`, `selection` (`configured` or `detected`), the measured `server_evidence` and any `note`. The fields are listed in the [report fields reference](../reference/report-fields.md#capture_mode).

Check `selection` first. If it says `detected` and the mode is wrong, read `server_evidence` to see which signal decided it, then set the mode explicitly. `on_nearly_every_frame` is reported but does not decide the mode, because a span gateway also appears on nearly every frame.
