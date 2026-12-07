# Evidence

`--evidence`: the full diagnostic data behind a report, what it adds to the summary, and when it is needed.

The examples use the synthetic capture `synthetic-data/hierarchy-traffic-dense.pcap`, run from the repository root.

## Summary and evidence

By default `standalone` prints a summary: the covering prefixes, packet and address counts, and the subnet hierarchy. `--evidence` replaces the summary with the diagnostic evidence that goatherd used to reach those results. It works with all three formats:

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --evidence > evidence.json
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --evidence --format text > evidence.txt
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --evidence --format jsonld > evidence.jsonld
```

The inference is the same with or without the option. Only the amount of detail in the output changes, and it changes a lot. For the synthetic capture of 3692 packets:

| Format | Summary | With `--evidence` |
|---|---|---|
| JSON | 28 KB | 3.2 MB |
| Text | 57 lines | 3766 lines |
| JSON-LD | 30 KB | 3.5 MB |

Size grows with the number of distinct source addresses.

The summary is the normal output. `--evidence` is for auditing why a prefix or depth was chosen, checking a result against known topology, and bug reports.

## What the evidence adds

The evidence report has the same top-level members as the summary, such as `capture`, `capture_mode`, `upstream_mac`, `overall`, `hop_layers` and `previous_hops`. These parts gain detail:

- **Each covering prefix** (`overall`, every entry of `hop_layers`, and the prefixes of each previous hop) gains:
  - `reference_address`: one observed source address that the others are compared with.
  - `variance_mask`: the bits in which observed addresses differ from the reference address, written as a dotted mask. For the synthetic capture the overall mask is `1.51.255.255`.
  - `bits`: one entry per address bit position (0 is the most significant). Each entry lists, for every combination of observed TTL, assumed initial TTL and estimated prior hops, how many packets had a 0 and how many had a 1 in that bit.
  - `prefix_topology`: the prefix tree built from the observed addresses, down to single `/32` addresses, with packet and distinct-source counts at each node.
- **Each previous hop** gains `arp_addresses`, the addresses that its MAC advertised in ARP, instead of the summary's `arp_address_count`. It also gains `sources`, one entry per distinct source address with its packet count, the packets sent toward the selected upstream gateway, and whether the previous hop's MAC advertised that address in ARP (`arp_sender_matches_previous_hop`).

The JSON and JSON-LD evidence reports also keep each previous hop's `subnet_hierarchy`. The text evidence report does not print the hierarchy. It prints the prefix trees and bit tables instead, for example:

```text
Overall
  Candidate: 10.0.0.0/7; packets: 3691; distinct sources: 640
  Reference: 10.0.29.223; XOR variance: 1.51.255.255
  Prefix tree:
    10.0.0.0/7 (packets: 3691; distinct sources: 640)
      10.0.0.0/10 (packets: 2024; distinct sources: 368)
```

and further down:

```text
  Bit TTL evidence (bit 0 is most significant):
    bit 0: TTL 63, initial 64, hops 1, zero 93, one 0
```

The summary text report shows the hierarchy. The evidence report shows the data behind it. [Prefix tree](../inference/prefix-tree.md) and [TTL estimation](../inference/ttl.md) explain how these tables turn into prefixes and depths.

## When inference fails

If goatherd cannot produce a report, for example because no upstream gateway can be selected, the summary output contains only `capture` and `inference_error`. With `--evidence`, the JSON and JSON-LD output also contain an `evidence` member with the data collected so far: every observed source address with its ARP senders and destination MACs (`addresses`), a prefix tree of those addresses (`candidate_prefix_tree`), and the per-previous-hop data. In the text format the previous hops are printed after the `Inference unavailable:` line. This is the way to see what was captured when no result could be inferred.

For example, naming an upstream MAC that does not appear in the capture leaves nothing to analyze:

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --upstream-mac 02:00:00:00:00:99 --evidence --format text
```

```text
Inference unavailable: no forwarded IPv4 packets observed for upstream MAC
Previous Ethernet hops (candidates; may be hosts):
  02:00:00:00:00:02: 10.0.0.0/10 (368 sources; 2024 packets)
```

(The capture lines before it and the rest of the output are omitted.) The previous hops shown are the real senders in the capture, which identifies the MAC to try instead. The command exits with status 0 here, because the capture itself was read.

## Evidence reports and SVG

The [`svg` command](svg-reports.md) draws summaries only. It rejects an evidence report with the error `expected a summary report, not an evidence dump`. To get both, run `standalone` twice: once with `--format jsonld` for the image and once with `--evidence` for the detail.

## Handling evidence files

An evidence report lists every distinct source address seen in the capture, with packet counts and ARP details. Handle it with the same care as the capture it came from.
