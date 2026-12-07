# SVG reports

Rendering a standalone report as SVG with the `svg` command, and what the drawing does and does not show.

The examples use the synthetic capture `synthetic-data/hierarchy-traffic-dense.pcap`, run from the repository root. The [introduction](../introduction.md) shows the image these commands produce for that capture.

## Rendering

The `svg` command reads a JSON-LD summary report and writes an SVG document to standard output. First save the report in the JSON-LD format, then render it:

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format jsonld > report.jsonld
goatherd svg report.jsonld > report.svg
```

With no file argument, or with `-`, the command reads the report from standard input. To skip the intermediate file:

```sh
goatherd standalone --pcap synthetic-data/hierarchy-traffic-dense.pcap --format jsonld | goatherd svg > report.svg
```

`svg` has no flags and always writes to standard output. The image is a single self-contained SVG with no scripts or external resources. Its size grows with the number of networks: the synthetic capture gives an image of about 2440 by 3430 pixels and 52 KB. The width is never less than 1200 pixels.

## What the image contains

From top to bottom, the image has these parts:

- **Radial network overview.** One radial tree per previous Ethernet hop. The previous sender is at the centre, and branches fan out where networks divide. Line width shows the number of distinct source addresses on a log scale.
- **Capture context.** The capture source, status and packet count, libpcap statistics or why they are unavailable, the capture mode, the selected upstream gateway (or capture host in server mode) with its addresses, packet counts and the overall observed range.
- **Subnet hierarchy.** One tree per previous Ethernet hop, drawn top to bottom by depth. The upstream gateway and the previous sender sit above each tree. Subnets and hosts sit on the row for their depth. A range sits half a row above the depth it leads to, which is where the logical gateway into that depth would be. Dashed guide lines mark each depth.
- **Closing notes.** Statements that the networks are posited, not verified, and that NAT leads are unconfirmed.

Each hierarchy node is a box labelled with its prefix and a short summary such as `subnet D3 32 src`, meaning kind, depth and distinct source addresses. The colours and markings are:

| Marking | Meaning |
|---|---|
| Blue box | `range` |
| Yellow outline | `subnet` |
| Dashed yellow outline | `host` |
| Thick outline and `NAT?` | The node has a possible NAT gateway |
| `+n small` | The node has `n` embedded networks of /30 or smaller |

Hover over a node in a browser to see its full evidence: the same line the text report prints for it, with `depth_weight`, the distinct sources at each hop count, embedded networks and NAT leads. The node kinds and fields are explained in [Subnet hierarchy](subnet-hierarchy.md).

## Limits of the drawing

The image uses the same evidence as the text and JSON reports and adds no inference. The image states these limits itself:

- Lines show address containment. They are not network links or packet paths.
- Depth is the estimated number of prior hops to a network's shallowest sources. Each step in depth stands for one logical gateway, not an identified router.
- The previous Ethernet sender may be a host, bridge, proxy or router. It is not automatically a TTL hop.
- Traffic without a previous-hop MAC or an estimated TTL is not placed in any hierarchy.
- Networks are groupings of observed addresses, not verified subnet boundaries. A missing `NAT?` marker does not prove that no NAT is present.

## Reports the command rejects

`svg` checks the report before drawing and exits with status 1 and an error message if the input is not suitable. It rejects:

- Input that is not a single JSON document, or that has trailing data after it.
- A JSON report without the JSON-LD `@type` and `name`. Render from `--format jsonld`, not `--format json`.
- An evidence dump made with `--evidence`. The error is `expected a summary report, not an evidence dump`. See [Evidence](evidence.md).
- A report that contains `inference_error` because goatherd could not produce a result. The error starts with `inference unavailable:`.
- A report whose prefixes are not IPv4, or whose hierarchy is inconsistent, for example a child prefix outside its parent or an unknown node kind.

An SVG is produced only from a complete, internally consistent summary report.
