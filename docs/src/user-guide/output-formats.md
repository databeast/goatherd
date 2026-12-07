# Output formats

The JSON, text and JSON-LD report formats, and which suits scripts, reading and SVG rendering.

The examples use the synthetic capture `synthetic-data/hierarchy-traffic-dense.pcap`, run from the repository root.

## Choosing a format

`standalone` takes `--format` with one of three values:

| Value | Output | Use it for |
|---|---|---|
| `json` (default) | Indented JSON object | Scripts and other programs |
| `text` | Plain lines with an indented hierarchy | Reading in a terminal |
| `jsonld` | The JSON report with JSON-LD `@context`, `@type` and `name` added | Linked-data tools and the [`svg` command](svg-reports.md) |

Every format describes the same report. The choice does not change what goatherd infers. The report goes to standard output:

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format json > report.json
```

Any other value is rejected before the capture is read, and the command exits with status 1:

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format xml
```

```text
Error: unsupported report format "xml" (choose json, jsonld or text)
```

By default each format holds a summary. `--evidence` replaces the summary with the full diagnostic evidence, in the same three formats. See [Evidence](evidence.md).

## JSON

JSON is the default. The top-level object has these members, in this order:

- `capture`: capture quality (source, status, packet counts, libpcap statistics or the reason they are unavailable).
- `capture_mode`: the selected mode (`span` or `server`), how it was selected, the evidence used and an optional note.
- `upstream_mac`, `upstream_arp_ips`, `selection`, `upstream_candidates`: the upstream gateway (or capture host in server mode), how it was chosen and the candidates that were compared.
- `forwarded_packets`, `unknown_ttl_packets`: packets used for inference and packets whose TTL could not be turned into a hop estimate.
- `overall`: the prefix covering all source addresses.
- `hop_layers`: one covering prefix for each estimated number of prior hops.
- `previous_hops`: one entry per previous Ethernet hop, with its own covering prefixes and its `subnet_hierarchy`.
- `unknown_previous_hop_packets`: packets that could not be attributed to a previous hop.

A covering prefix looks like this:

```json
{
  "estimated_prior_hops": 6,
  "candidate_prefix": "11.17.40.0/26",
  "packets": 133,
  "distinct_source_addresses": 16
}
```

`estimated_prior_hops` is present only in the per-hop layers. A hierarchy node carries `kind`, `depth`, `depth_weight`, `boundary_source_observed` and its `depth_evidence`:

```json
{
  "candidate_prefix": "10.0.0.0/16",
  "depth": 1,
  "kind": "subnet",
  "depth_weight": 1,
  "boundary_source_observed": false,
  "distinct_source_addresses": 16,
  "depth_evidence": [
    {
      "estimated_prior_hops": 1,
      "distinct_source_addresses": 16
    }
  ]
}
```

For the hierarchy fields see [Subnet hierarchy](subnet-hierarchy.md). Every field is listed in [Report fields](../reference/report-fields.md).

When goatherd cannot produce a report, the JSON object contains `capture` and `inference_error` instead of the members above. If the capture itself failed, for example because the pcap cannot be opened, the command also exits with status 1. If the capture was read but inference failed, for example because no upstream gateway was found, the exit status is 0. A script should therefore check for `inference_error`, not only the exit status.

## Text

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format text
```

The text format is the same summary as plain lines, 57 for the synthetic capture. It starts with capture quality and the gateway choice, prints the two disclaimers that apply to every prefix, and then lists the covering prefixes:

```text
Capture mode: span (detected)
Upstream: 02:00:00:00:00:01 (observed); ARP addresses: 203.0.113.1
Forwarded packets: 3691; unestimated TTL packets: 0
Candidate prefixes are observed-address groupings, not verified subnet boundaries.
Possible NAT gateways are addresses seen at several estimated depths or initial TTLs, not confirmations.
Overall: 10.0.0.0/7 (640 distinct source IP addresses; 3691 packets)
Estimated prior hops 1: 10.0.0.0/7 (32 distinct source IP addresses; 146 packets)
```

Each previous Ethernet hop follows, with its subnet hierarchy as an indented tree:

```text
Previous Ethernet hop 02:00:00:00:00:02 (may be a host): 10.0.0.0/10 (368 distinct source IP addresses; 2024 packets)
  Subnet hierarchy (depth = estimated prior hops of the shallowest sources; weight = depth separation from sibling):
    10.0.0.0/10 range, depth 1, weight n/a, 368 distinct source IP addresses (hops:sources 1:16 2:48 3:112 4:160 5:32)
      10.0.0.0/16 subnet, depth 1, weight 1.00, 16 distinct source IP addresses (hops:sources 1:16)
```

The text format rounds `depth_weight` to two decimals and leaves out some JSON fields, such as `upstream_candidates` and the per-hop layers of each previous hop. Use JSON when you need every value. [Reading a report](reading-reports.md) walks through the text report line by line.

In server mode the gateway lines are labelled `Capture host` and `Remote client packets` instead of `Upstream` and `Forwarded packets`. See [Capture modes](capture-modes.md).

## JSON-LD

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format jsonld > report.jsonld
```

The JSON-LD report has the same members as the JSON report, preceded by three more:

- `@context`: sets the vocabulary to `https://github.com/databeast/goatherd#`, maps `name` to `schema:name`, and marks the list-valued members (`hop_layers`, `previous_hops`, `subnet_hierarchy`, `children`, `depth_evidence` and others) as ordered lists.
- `@type`: `schema:Dataset`.
- `name`: `Goatherd network discovery report`.

A JSON-LD processor therefore reads the report as a dataset whose member names are terms in the goatherd vocabulary, with the order of lists preserved. A program that does not understand JSON-LD can ignore the three extra members and read the rest as plain JSON.

The `svg` command reads only JSON-LD summary reports. See [SVG reports](svg-reports.md).
