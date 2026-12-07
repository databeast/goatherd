# Trust and failure modes

The conditions that make a report wrong or incomplete, and the report field that signals each one.

Every result is an inference from headers that crossed one capture point. Prefixes are the narrowest groupings the evidence does not rule out, not verified subnet boundaries. Topology is logical: each TTL step stands for one gateway, and lines show address containment, not links. Silent hosts are absent.

## Failure modes

| Condition | Effect on the report | Signal |
|---|---|---|
| Packets dropped by the kernel or interface | The report is a sample. Addresses can be missing and prefixes shift. | `capture.pcap_stats.dropped`, `interface_dropped`. Zero can also mean the platform does not report drops (`pcap_stats_note`). |
| Capture point does not see forwarded traffic | No gateway can be selected, or the report describes one host. | `no upstream candidate` error; low `forwarded_packets`. See [Capture points](capture-points.md). |
| Wrong gateway selected | Everything downstream describes the wrong traffic. | `upstream_candidates` with close SYN counts; `arp_advertised` false on the winner. See [Gateway selection](gateway-selection.md#when-selection-picks-wrong). |
| Wrong capture mode | Span analysed as server, or the reverse. | `capture_mode.selection` is `detected` and a `note` is present. See [Capture modes](capture-modes.md). |
| Host with an unusual initial TTL | The host lands at the wrong depth, or gets no estimate. | `unknown_ttl_packets`; a lone source at an odd depth in `depth_evidence`. See [TTL estimation](../inference/ttl.md#limits). |
| NAT | Translated hosts collapse onto one address. Hosts behind the gateway are invisible. | `possible_nat_gateways`. No lead does not mean no NAT. See [NAT leads](../inference/nat.md). |
| Asymmetric or multiple paths | One source arrives at two depths. | Shows up as a NAT lead. |
| Idle parts of a subnet | The prefix is narrower than the real subnet. | Small `distinct_source_addresses` for the node. |
| One distant outlier address | Covering prefixes widen sharply. | `overall` and `hop_layers` much wider than the hierarchy nodes. Read the hierarchy, not the covering prefix. |
| Weak depth separation | A boundary rests on little evidence. | `depth_weight` well below 1. |
| A source at a network or broadcast address | The drawn prefix is contradicted by an observation. | `boundary_source_observed` true. |
| Routed /30-or-smaller networks inside a subnet | Not treated as a TTL step. | `embedded_small_networks`. |
| Bridges, proxy ARP, directly attached hosts | A previous Ethernet hop is not a router. | Every previous hop is labelled "may be a host"; check `arp_address_count`. |
| 802.1Q trunk capture | VLAN tags are not read, so all VLANs are analysed together. | Distinct previous-hop MACs may separate them; nothing else does. |

## Depth

Accuracy is expected to fall with depth. Each extra layer depends on more TTL estimates and on enough distinct sources at that depth to separate siblings. In the one [controlled sample](../fixtures/evaluator.md#one-controlled-sample), every packet got its true depth, but source-set matches fell from 4 of 4 configured prefixes at depth 1 to 2 of 6 at depth 5.

## What more traffic changes

Within one depth, more traffic can only contradict a subnet boundary. A new source can rule out a candidate prefix but cannot make a ruled-out one viable again. The result as a whole is not monotonic. New sources at other depths can create or remove TTL steps, and new NAT leads change the per-depth counts.
