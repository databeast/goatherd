# Report fields

Every field in goatherd's JSON and JSON-LD reports, including those that appear only with `--evidence`.

[Source repository](https://github.com/databeast/goatherd)

The field names come from `src/reporter/jsonreport.go`, `src/reporter/jsonldreport.go`, `src/reporter/summary.go` and the report types in `src/internal/discovery`. The examples were produced by running `goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap` and trimmed for length.

## Report shapes

`standalone` writes one of two shapes for each of the `json` and `jsonld` formats.

| Command | Shape | Contents |
|---|---|---|
| `standalone --pcap file` | Summary | Candidate prefixes, hop layers and the subnet hierarchy. No per-bit tables or prefix trees. |
| `standalone --pcap file --evidence` | Evidence | Everything in the summary, plus per-bit TTL tables, prefix trees and per-hop source lists. |
| Either, when inference fails | Unavailable | `capture` and `inference_error`. With `--evidence`, also `evidence`. |

For the dense synthetic capture the summary is about 28 KB and the evidence report about 3 MB.

Candidate prefixes are observed-address groupings, not verified subnet boundaries. Every `candidate_prefix` field below carries that meaning.

## Summary report (JSON)

### Top level

| Field | Type | Meaning |
|---|---|---|
| `capture` | object | Capture quality. Omitted when no snapshot is available. See [capture](#capture). |
| `capture_mode` | object | Whether the capture was read as `span` or `server`, and why. See [capture_mode](#capture_mode). |
| `upstream_mac` | string | The selected upstream gateway MAC on a span link. In server mode, the capture host's MAC. |
| `upstream_arp_ips` | array of strings | IPv4 addresses that ARP associated with `upstream_mac`. |
| `selection` | string | `observed` when the MAC was chosen from the capture, `configured` when `--upstream-mac` supplied it. |
| `upstream_candidates` | array | Gateway candidates. See [upstream_candidates](#upstream_candidates). |
| `forwarded_packets` | number | Packets addressed to the selected MAC that were analyzed. In server mode these are remote client packets. |
| `unknown_ttl_packets` | number | Analyzed packets whose TTL gave no estimate within `--max-hops`. |
| `overall` | object | One [candidate subnet](#candidate-subnet-summary-form) covering all analyzed source addresses. |
| `hop_layers` | array | One candidate subnet per estimated prior-hop depth. |
| `previous_hops` | array | One entry per previous Ethernet hop. Omitted when none were seen. See [previous_hops](#previous_hops-summary-form). |
| `unknown_previous_hop_packets` | number | Packets whose previous-hop MAC could not be attributed. |

### capture

Capture quality is reported separately from inferred network evidence.

| Field | Type | Meaning |
|---|---|---|
| `status` | string | State of the capture, for example `completed`. |
| `source` | string | The pcap file name or the interface. |
| `started_at`, `updated_at` | string (RFC 3339) | Start time and time of the last completed update. |
| `duration_ms` | number | Elapsed capture time in milliseconds. |
| `packets` | number | Packets captured. |
| `arp_packets` | number | ARP packets among them. |
| `ipv4_packets` | number | IPv4 packets among them. |
| `pcap_stats` | object or `null` | libpcap counters `received`, `dropped` and `interface_dropped`. `null` for pcap files. |
| `pcap_stats_note` | string | Platform caveat about the counters. Omitted when empty. |
| `pcap_stats_unavailable` | string | Why `pcap_stats` is `null`. Omitted when statistics exist. |
| `capture_error` | string | Error that ended the capture. Omitted when there was none. |

```json
"capture": {
  "status": "completed",
  "source": "synthetic-data/hierarchy-traffic-dense.pcap",
  "started_at": "2026-12-07T00:00:48.178206996Z",
  "updated_at": "2026-12-07T00:00:48.210317264Z",
  "duration_ms": 32,
  "packets": 3692,
  "arp_packets": 1,
  "ipv4_packets": 3691,
  "pcap_stats": null,
  "pcap_stats_unavailable": "statistics are unavailable for offline captures"
}
```

### capture_mode

| Field | Type | Meaning |
|---|---|---|
| `mode` | string | `span` or `server`. |
| `selection` | string | `detected` when goatherd chose the mode, `configured` when `--span` or `--server` did. |
| `server_evidence` | object | The signals used for detection. See below. |
| `gateway_mac` | string | Server mode only. The MAC that delivers remote clients to the capture host. |
| `local_subnets` | array of strings | Server mode only. The `--local-subnet` values. |
| `skipped_local_client_packets` | number | Server mode only. Packets from local clients that were not analyzed. |
| `note` | string | Explains a detection result, for example a span capture that looks server-like. Omitted when empty. |

`server_evidence` fields:

| Field | Type | Meaning |
|---|---|---|
| `syn_receiver_mac` | string | The MAC receiving the most TCP SYNs. Omitted when no SYN was seen. |
| `syn_packets` | number | SYN packets counted. |
| `distinct_syn_sources` | number | Distinct source addresses of those SYNs. |
| `syn_destination_addresses` | array of strings | The few destination addresses the SYNs collapse onto. |
| `syn_destination_share` | number | Share of SYNs going to those addresses, 0 to 1. |
| `syns_concentrated` | boolean | Several sources send SYNs to a few addresses of the receiver. |
| `unicast_frame_share` | number | Share of frames that the receiver sent or received, 0 to 1. |
| `on_nearly_every_frame` | boolean | The receiver sends or receives nearly every frame. |
| `sent_packets` | number | Frames the receiver itself sent. |
| `originated_share` | number | Share of the receiver's own frames that left from its SYN destination addresses at zero prior hops. |
| `originates_own_frames` | boolean | `originated_share` is high enough to indicate a server rather than a forwarding gateway. |

In the sample capture the SYNs are concentrated and the receiver sent no frames, so `mode` is `span` and `note` says to use `--server` if the capture was taken on that host.

### upstream_candidates

Gateway candidates are scored by outbound TCP SYN volume. ARP corroborates a candidate and breaks ties, but is not required.

| Field | Type | Meaning |
|---|---|---|
| `mac` | string | Candidate gateway MAC. |
| `outbound_syn_packets` | number | TCP SYN packets sent toward this MAC. |
| `arp_advertised` | boolean | ARP associated an address with this MAC. |

```json
"upstream_candidates": [
  { "mac": "02:00:00:00:00:01", "outbound_syn_packets": 3691, "arp_advertised": true }
]
```

### Candidate subnet (summary form)

`overall`, each `hop_layers` entry, and the `overall`, `toward_selected_upstream` and `toward_upstream_hop_layers` fields of a previous hop all use this shape.

| Field | Type | Meaning |
|---|---|---|
| `estimated_prior_hops` | number | Estimated hops before the capture point. Present on hop layers. Omitted on `overall`. |
| `candidate_prefix` | string | The smallest prefix that contains the source addresses in the group. |
| `packets` | number | Packets from those sources. |
| `distinct_source_addresses` | number | Distinct source addresses in the group. Repeated packets from one address count once. |

```json
"overall": {
  "candidate_prefix": "10.0.0.0/7",
  "packets": 3691,
  "distinct_source_addresses": 640
}
```

### previous_hops (summary form)

A previous hop is the Ethernet source MAC of frames sent to the selected upstream. It may be a router or a directly attached host. Each previous hop has its own hierarchy because distinct previous hops are distinct logical gateways.

| Field | Type | Meaning |
|---|---|---|
| `mac` | string | Previous-hop MAC. |
| `arp_address_count` | number | Number of addresses ARP associated with this MAC. |
| `overall` | candidate subnet | All sources seen behind this MAC. |
| `toward_selected_upstream` | candidate subnet | Sources whose frames were forwarded to the selected upstream. Omitted when none were. |
| `toward_upstream_hop_layers` | array of candidate subnets | The same traffic split by estimated prior hops. Present only with `toward_selected_upstream`. |
| `subnet_hierarchy` | array of [hierarchy nodes](#subnet-hierarchy-nodes) | The logical hierarchy for this hop's traffic toward the upstream. Omitted when empty. |

## Subnet hierarchy nodes

`subnet_hierarchy` is a tree of `HierarchyNode` objects. The same shape appears in summary and evidence reports.

| Field | Type | Meaning |
|---|---|---|
| `candidate_prefix` | string | Prefix of the posited network. |
| `depth` | number | Estimated prior hops of the node's shallowest sources. Each TTL step is one logical gateway. |
| `kind` | string | `range`, `subnet` or `host`. A `range` contains a deeper network, a `subnet` has sources at a single depth, and a `host` is one source address with no evidence for a network size. |
| `depth_weight` | number | Depth separation from the sibling node, from 0 (the split says nothing about depth) to 1 (the two halves share no depth). Omitted when there is no sibling to compare. |
| `boundary_source_observed` | boolean | The prefix's network or broadcast address was seen as a source address, which contradicts it being a subnet boundary. |
| `distinct_source_addresses` | number | Distinct sources inside the node. |
| `depth_evidence` | array | Source counts per depth: `estimated_prior_hops` and `distinct_source_addresses`. |
| `possible_nat_gateways` | array | NAT leads. Omitted when empty. See below. |
| `embedded_small_networks` | array | Deeper source groups of `/30` or finer inside a subnet. They do not split the subnet. Omitted when empty. |
| `children` | array of hierarchy nodes | Nested networks. Omitted when empty. |

`possible_nat_gateways` entries:

| Field | Type | Meaning |
|---|---|---|
| `address` | string | A source address seen at more than one estimated depth or with more than one assumed initial TTL. |
| `estimated_prior_hops` | array of numbers | The depths seen for that address. |
| `assumed_initial_ttls` | array of numbers | The initial TTLs assumed for that address. |

A NAT lead is not a confirmation. Hosts sharing an address can produce the same pattern.

`embedded_small_networks` entries have `candidate_prefix`, `estimated_prior_hops` and `distinct_source_addresses`.

The sample capture contains `range` and `subnet` nodes and no NAT leads or embedded networks. One `subnet` node:

```json
{
  "candidate_prefix": "10.0.0.0/16",
  "depth": 1,
  "kind": "subnet",
  "depth_weight": 1,
  "boundary_source_observed": false,
  "distinct_source_addresses": 16,
  "depth_evidence": [
    { "estimated_prior_hops": 1, "distinct_source_addresses": 16 }
  ]
}
```

## Evidence report (JSON, `--evidence`)

The evidence report is the full `discovery.Report`. Top-level fields not listed here are the same as in the summary report.

### Differences from the summary

| Field | Summary | Evidence |
|---|---|---|
| `overall` | Candidate subnet | [Layer](#layer) |
| `hop_layers` | Candidate subnets | Layers |
| `previous_hops[].arp_address_count` | Present | Replaced by `arp_addresses`, the full address list |
| `previous_hops[].sources` | Absent | Present |
| `previous_hops[].overall`, `toward_selected_upstream`, `toward_upstream_hop_layers` | Candidate subnets | Layers |
| `previous_hops[].subnet_hierarchy` | Present | Present, unchanged |

### Layer

A layer is a candidate subnet plus the evidence behind it.

| Field | Type | Meaning |
|---|---|---|
| `estimated_prior_hops` | number | Depth of the layer. Omitted on `overall`. |
| `candidate_prefix` | string | Common prefix of the sources. |
| `reference_address` | string | A source address from the group that the bit evidence is measured against. |
| `variance_mask` | string | Dotted-quad mask of the bit positions where sources differed. |
| `packets` | number | Packets from the group. |
| `distinct_source_addresses` | number | Distinct sources. |
| `bits` | array | Per-bit evidence. See below. |
| `prefix_topology` | object | The common-prefix tree. See below. |

```json
"overall": {
  "candidate_prefix": "10.0.0.0/7",
  "reference_address": "10.0.29.223",
  "variance_mask": "1.51.255.255",
  "packets": 3691,
  "distinct_source_addresses": 640
}
```

`bits` entries:

| Field | Type | Meaning |
|---|---|---|
| `position` | number | Index of the address bit, starting at 0. |
| `ttl_counts` | array | One entry per observed TTL. |

`ttl_counts` entries:

| Field | Type | Meaning |
|---|---|---|
| `observed_ttl` | number | TTL seen in the packet. |
| `assumed_initial_ttl` | number or `null` | The nearest common initial TTL (32, 64, 128 or 255) within `--max-hops`. `null` when none fits. |
| `estimated_prior_hops` | number or `null` | `assumed_initial_ttl` minus `observed_ttl`. `null` when there is no estimate. |
| `zero` | number | Packets whose address had this bit as 0. |
| `one` | number | Packets whose address had this bit as 1. |

```json
{ "observed_ttl": 63, "assumed_initial_ttl": 64, "estimated_prior_hops": 1, "zero": 93, "one": 0 }
```

`prefix_topology` is a tree of nodes with `candidate_prefix`, `packets`, `distinct_source_addresses` and an optional `children` array. Nodes are candidates and do not assert routes or subnet masks.

### previous_hops (evidence form)

| Field | Type | Meaning |
|---|---|---|
| `mac` | string | Previous-hop MAC. |
| `arp_addresses` | array of strings | Addresses ARP associated with this MAC. |
| `sources` | array | Source addresses behind this MAC. |
| `overall` | layer | All sources behind this MAC. |
| `toward_selected_upstream` | layer | Traffic forwarded to the selected upstream. Omitted when none. |
| `toward_upstream_hop_layers` | array of layers | The same traffic by estimated prior hops. Omitted when empty. |
| `subnet_hierarchy` | array of hierarchy nodes | As in the summary. Omitted when empty. |

`sources` entries:

| Field | Type | Meaning |
|---|---|---|
| `address` | string | Source IPv4 address. |
| `packets` | number | Packets from this address through this MAC. |
| `toward_selected_upstream_packets` | number | How many of those went to the selected upstream. |
| `arp_sender_matches_previous_hop` | boolean | An ARP message from this address came from this MAC. |

## JSON-LD

`--format jsonld` writes the same data as `json` with a JSON-LD context. The field names above are unchanged, so a consumer can read either format with the same code.

### Summary report in JSON-LD

The summary adds three top-level fields to the JSON summary:

| Field | Value |
|---|---|
| `@context` | An inline context object, described below. |
| `@type` | `schema:Dataset`. |
| `name` | `Goatherd network discovery report`. |

The summary does not add `@type` to nested objects.

### Evidence report in JSON-LD

The evidence report adds the same three fields and also gives these objects an `@type`:

| Object | `@type` |
|---|---|
| Each `upstream_candidates` entry | `goatherd:GatewayCandidate` |
| `overall` and each `hop_layers` entry | `goatherd:AddressLayer` |
| Each `bits` entry | `goatherd:BitObservation` |
| Each `ttl_counts` entry | `goatherd:TTLObservation` |
| Each `prefix_topology` node, including `children` | `goatherd:PrefixCandidate` |

The `@type` field is the first field of those objects. `previous_hops` entries and their nested layers are written as in the JSON evidence report, without `@type`.

```json
{
  "@type": "goatherd:TTLObservation",
  "observed_ttl": 63,
  "assumed_initial_ttl": 64,
  "estimated_prior_hops": 1,
  "zero": 93,
  "one": 0
}
```

### Context

The context is inline. It defines the vocabulary and prefixes, and marks array-valued terms as ordered lists with `@container: @list`.

| Context entry | Value |
|---|---|
| `@vocab` | `https://github.com/databeast/goatherd#` |
| `goatherd` | `https://github.com/databeast/goatherd#`, the prefix used by the `@type` values above. |
| `schema` | `https://schema.org/` |
| `name` | `schema:name` |

The vocabulary IRI names goatherd terms. It is not a hosted context document.

`@list` terms in the summary report: `upstream_arp_ips`, `upstream_candidates`, `hop_layers`, `previous_hops`, `toward_upstream_hop_layers`, `subnet_hierarchy`, `children`, `depth_evidence`, `possible_nat_gateways`, `assumed_initial_ttls`.

`@list` terms in the evidence report: `upstream_arp_ips`, `upstream_candidates`, `hop_layers`, `bits`, `ttl_counts`, `children`.

## Unavailable report

When inference cannot produce a report, for example because the capture failed or contained no usable traffic, `json` and `jsonld` output has this shape instead.

| Field | Type | Meaning |
|---|---|---|
| `capture` | object | The [capture](#capture) snapshot. Always present. |
| `inference_error` | string | Why no report was produced. |
| `evidence` | object | Present only with `--evidence`. Contains `addresses`, `candidate_prefix_tree`, `previous_hops` and `unknown_previous_hop_packets`. |
| `@context`, `@type` | | `jsonld` only. The context holds only `@vocab` and `schema`, and `@type` is `schema:Dataset`. |

Fields of `evidence`:

| Field | Type | Meaning |
|---|---|---|
| `addresses` | array | Per source address: `address`, `arp_macs` and `destination_macs` (each with `mac`, `packets` and `toward_selected_upstream_packets`). |
| `candidate_prefix_tree` | object | Prefix tree with `candidate_prefix`, `ipv4_source_packets`, `distinct_observed_addresses` and `children`. Omitted when empty. |
| `previous_hops` | array | As in the evidence report. Omitted when empty. |
| `unknown_previous_hop_packets` | number | Packets with no attributable previous hop. |

## Related pages

- [Reading reports](../user-guide/reading-reports.md)
- [Output formats](../user-guide/output-formats.md)
- [Subnet hierarchy](../user-guide/subnet-hierarchy.md)
