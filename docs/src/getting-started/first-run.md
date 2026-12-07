# Analyzing a capture file

Running goatherd on a pcap file, what to check first in the report, and which engagement captures it accepts.

The examples use the synthetic capture `synthetic-data/hierarchy-traffic-dense.pcap` from the repository: generated traffic with a known layout. They call `goatherd` from the repository root ([paths used in examples](installation.md#paths-used-in-examples)). The output shown is from running each command as written. Capture start and end times will differ.

## Run the analysis

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format text
```

`--format` accepts `json` (default), `jsonld` and `text`. The report goes to standard output. With `json`, nothing goes to standard error on success. The report opens with the capture and with how goatherd decided what to analyze:

```text
Capture: synthetic-data/hierarchy-traffic-dense.pcap (completed)
Captured packets: 3692; ARP: 1; IPv4: 3691
libpcap statistics unavailable: statistics are unavailable for offline captures
Capture mode: span (detected)
Note: inbound SYNs concentrate on 198.51.100.1 but the receiver sent no frames to confirm it is their endpoint; use --server if this capture was taken on that host
Upstream: 02:00:00:00:00:01 (observed); ARP addresses: 203.0.113.1
Forwarded packets: 3691; unestimated TTL packets: 0
Candidate prefixes are observed-address groupings, not verified subnet boundaries.
Possible NAT gateways are addresses seen at several estimated depths or initial TTLs, not confirmations.
Overall: 10.0.0.0/7 (640 distinct source IP addresses; 3691 packets)
Estimated prior hops 1: 10.0.0.0/7 (32 distinct source IP addresses; 146 packets)
...
Estimated prior hops 6: 11.17.40.0/26 (16 distinct source IP addresses; 133 packets)
Previous Ethernet hop 02:00:00:00:00:02 (may be a host): 10.0.0.0/10 (368 distinct source IP addresses; 2024 packets)
  Subnet hierarchy (depth = estimated prior hops of the shallowest sources; weight = depth separation from sibling):
    10.0.0.0/10 range, depth 1, weight n/a, 368 distinct source IP addresses (hops:sources 1:16 2:48 3:112 4:160 5:32)
      10.0.0.0/16 subnet, depth 1, weight 1.00, 16 distinct source IP addresses (hops:sources 1:16)
      10.16.0.0/14 range, depth 2, weight 1.00, 176 distinct source IP addresses (hops:sources 2:16 3:48 4:80 5:32)
...
```

(The `Started:` line is omitted and the output is truncated; the full report is 57 lines.)

The indented tree under each previous Ethernet hop is the result: candidate subnets placed by estimated router depth. Here `10.16.0.0/14` sits one router further away than `10.0.0.0/16`. Every line and field is explained in [Reading a report](../user-guide/reading-reports.md) and [Subnet hierarchy](../user-guide/subnet-hierarchy.md).

## What to check first

1. **`Captured packets` against `IPv4`.** Non-IPv4 traffic is ignored. A large gap means much of the capture was not analysable.
2. **`Capture mode` and any `Note`.** A detected mode with a note is a guess. Force it with `--span` or `--server` if you know where the capture was taken ([Capture modes](../user-guide/capture-modes.md)).
3. **`Upstream`.** The gateway choice decides which traffic is analysed. `observed` with ARP addresses is the strongest case. The competing candidates appear only in JSON (`upstream_candidates`). Override with `--upstream-mac` ([Gateway selection](../user-guide/gateway-selection.md)).
4. **`Forwarded packets` against `IPv4`, and `unestimated TTL packets`.** Forwarded packets are the ones analysed. Unestimated packets (JSON `unknown_ttl_packets`) had a TTL more than `--max-hops` (default 6) below every common initial value, and have no depth.

[Trust and failure modes](../user-guide/trust.md) maps the remaining failure conditions to report fields.

## Engagement captures

Tested input handling:

| Input | Result |
|---|---|
| pcap or pcapng, Ethernet link type | Analysed |
| 802.1Q-tagged frames | Analysed. Tags are not read, so all VLANs on a trunk are analysed together. |
| Snaplen of 54 bytes or more (plus 4 per VLAN tag) | Analysed. That covers the Ethernet, IPv4 and TCP headers, which are all goatherd reads. Shorter snaplens lose the TCP flags and with them gateway selection. |
| Linux cooked capture (`tcpdump -i any`), raw IP, 802.11 | Rejected with `unsupported capture link type ...: Ethernet is required`, exit status 1 |
| IPv6 | Ignored |

Other properties of the input:

- **One file per run.** Merge several captures first, for example with `mergecap -w merged.pcap a.pcap b.pcap`. Timestamps are not used in the analysis, so merge order does not matter.
- **No filter or time window.** Pre-filter with `tcpdump -r in.pcap -w out.pcap '<filter>'`, or cut a window with `editcap -A`/`-B`.
- **Direction.** In span mode only frames addressed to the gateway's MAC are analysed. A capture of the outbound direction alone is enough. A capture of the inbound direction alone gives nothing to analyse, with or without `--upstream-mac`.
- **Size.** A 65 MB, 856,000-packet capture takes about 6 seconds and 0.5 GB of memory. See [Resource use](../footprint.md#resource-use).

## Failure behavior

If the pcap cannot be opened, goatherd exits with status 1 and the JSON on standard output carries the failure:

```sh
goatherd standalone --pcap /nonexistent.pcap
```

```json
{
  "capture": {
    "status": "failed",
    "source": "/nonexistent.pcap",
    "packets": 0,
    "capture_error": "open capture: /nonexistent.pcap: No such file or directory"
  },
  "inference_error": "open capture: /nonexistent.pcap: No such file or directory"
}
```

(Timestamps and similar fields omitted.) The message also goes to standard error with the usage text. When the capture is read but inference fails, the exit status is 0 and only `inference_error` marks the failure. See [Exit status](../reference/commands.md#exit-status).
