# Reading a report

A report section by section: capture quality, gateway selection, candidate prefixes, hop estimates, previous hops and NAT leads.

The examples use the text format on the synthetic capture `synthetic-data/hierarchy-traffic-dense.pcap`. The JSON field names are given in parentheses. The report is a summary by default. Add `--evidence` for the full diagnostic report (see [Evidence](evidence.md)), and see [Output formats](output-formats.md) for the formats themselves.

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format text
```

## Capture quality

The first lines describe the capture itself (`capture`):

```text
Capture: synthetic-data/hierarchy-traffic-dense.pcap (completed)
Started: ...; updated: ...; duration: 32 ms
Captured packets: 3692; ARP: 1; IPv4: 3691
libpcap statistics unavailable: statistics are unavailable for offline captures
```

- `status` and `source` say what was read and whether the capture finished.
- `packets`, `arp_packets` and `ipv4_packets` count what goatherd decoded. Only IPv4 and ARP over Ethernet are used as evidence.
- On a live capture the line `libpcap received: N; dropped: N; interface dropped: N` replaces the "unavailable" line (`pcap_stats`). Offline files have no such statistics, so `pcap_stats` is `null` and `pcap_stats_unavailable` gives the reason.
- Non-zero `dropped` or `interface dropped` means the kernel or interface discarded packets before goatherd saw them. The report is then based on a sample, which can hide addresses and shift prefixes.
- `capture_error` appears only if the capture stopped on an error.

If inference cannot produce a report at all, the output carries the capture quality and an `inference_error` (text: `Inference unavailable: ...`), plus previous-hop evidence when there is any. A tied gateway choice is one such case, described below. The exit status is then 0; see [Exit status](../reference/commands.md#exit-status).

## Capture mode

```text
Capture mode: span (detected)
Note: inbound SYNs concentrate on 198.51.100.1 but the receiver sent no frames to confirm it is their endpoint; use --server if this capture was taken on that host
```

`capture_mode.mode` is `span` or `server`. `selection` is `detected` when goatherd decided and `configured` when you passed `--span` or `--server`. A `note` explains an uncertain detection. The criteria and options are in [Capture modes](capture-modes.md). In server mode the labels change: "Upstream" becomes "Capture host" and "Forwarded packets" becomes "Remote client packets".

## Gateway selection

```text
Upstream: 02:00:00:00:00:01 (observed); ARP addresses: 203.0.113.1
Forwarded packets: 3691; unestimated TTL packets: 0
```

`upstream_mac` is the Ethernet address goatherd treats as the upstream gateway. Only packets sent to that MAC count as forwarded traffic. `selection` is:

- `observed`: chosen from the traffic.
- `configured`: you supplied `--upstream-mac`.

`upstream_arp_ips` lists IPv4 addresses that MAC advertised in ARP. The list can be empty, as ARP corroborates but is not required.

`upstream_candidates` (text: "Upstream candidates (outbound TCP SYN packets)") lists each competing MAC with `outbound_syn_packets` and `arp_advertised`. The text format prints this section only when the report is not a summary, so use JSON to see it. A clear winner has far more SYNs than the rest. If two candidates are tied on SYNs and ARP does not separate them, goatherd stops with an error asking for `--upstream-mac`. See [Gateway selection](gateway-selection.md).

`forwarded_packets` is the number of packets used for inference. `unknown_ttl_packets` counts those whose TTL could not be matched to an initial TTL within `--max-hops`. They are in the totals but have no hop estimate.

## Candidate prefixes

```text
Candidate prefixes are observed-address groupings, not verified subnet boundaries.
Overall: 10.0.0.0/7 (640 distinct source IP addresses; 3691 packets)
```

A `candidate_prefix` is the smallest prefix covering the source addresses in a group. It describes what was seen, not a configured subnet. `10.0.0.0/7` here spans both observed `10.x` and `11.x` addresses, so it only means "everything seen".

`distinct_source_addresses` counts each source address once. `packets` counts traffic, and is context only: it does not influence the prefixes or the hierarchy.

## Hop estimates

```text
Estimated prior hops 1: 10.0.0.0/7 (32 distinct source IP addresses; 146 packets)
Estimated prior hops 2: 10.0.0.0/7 (80 distinct source IP addresses; 297 packets)
...
Estimated prior hops 6: 11.17.40.0/26 (16 distinct source IP addresses; 133 packets)
```

Each entry in `hop_layers` groups sources whose TTL suggests the same number of routers (`estimated_prior_hops`) between the source and the capture point. goatherd picks the nearest common initial TTL (such as 64, 128 or 255) at or above the observed TTL, within `--max-hops`. A layer without a hop estimate is shown as "unknown". The estimate assumes common operating system defaults, so a host with an unusual initial TTL lands in the wrong layer.

Prefixes inside each layer are usually tighter than the overall one. Layer 6 above is one `/26`.

## Previous Ethernet hops

```text
Previous Ethernet hop 02:00:00:00:00:02 (may be a host): 10.0.0.0/10 (368 distinct source IP addresses; 2024 packets)
```

`previous_hops` groups traffic by the Ethernet source MAC of each frame, which is the device that delivered it to the capture point. The label "may be a host" reflects that a MAC alone does not show whether the device is a router. Each entry has its own `overall` prefix, `toward_selected_upstream` prefix, per-hop `toward_upstream_hop_layers` and a `subnet_hierarchy`. `arp_address_count` is the number of ARP addresses seen for that MAC. The hierarchy is explained in [Subnet hierarchy](subnet-hierarchy.md).

`unknown_previous_hop_packets` counts packets that could not be attributed to a previous hop.

## NAT leads

```text
10.10.0.0/24 subnet, depth 1, weight 1.00, 7 distinct source IP addresses (hops:sources 1:7); possible NAT gateway 10.10.0.77 (hops 1,2; initial TTLs 64,128)
```

This line comes from the `nat-gateway` synthetic fixture. A NAT lead (`possible_nat_gateways`) is a single source address seen at more than one estimated depth, or with more than one assumed initial TTL. A gateway that translates traffic from hosts behind it produces this pattern: its own packets arrive with one TTL and translated packets from deeper hosts with another. `address` is the lead, `estimated_prior_hops` its depths and `assumed_initial_ttls` the TTLs.

A lead is not a confirmation. Hosts that share an address in other ways, or a host whose TTL changes, give the same signal. The lead is attached to the subnet or host node that contains it, and its address counts at its shallowest depth only, so translated traffic does not create a false depth step. Details are in [NAT inference](../inference/nat.md).

## Limits

The conditions that make a report wrong, and the fields that signal them, are in [Trust and failure modes](trust.md).
