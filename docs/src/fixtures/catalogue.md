# Scenario catalogue

Generating the synthetic captures, what each scenario exercises, and the ground-truth manifest that accompanies each capture.

Synthetic scenarios are deterministic Ethernet captures built from a known network. Each comes with a manifest that records what the network really looked like, so a report can be compared with the truth. The generator is `src/tools/synthetic`, backed by `src/internal/synthetic`.

## Generating scenarios

Build and run the generator. The output directory must already exist.

```sh
go build -o /tmp/synthetic ./tools/synthetic     # run from the src directory
mkdir -p /tmp/fixtures
/tmp/synthetic -out /tmp/fixtures
```

The command prints the path of every file it writes. For each scenario it writes two files:

- `<scenario>.pcap`, the capture.
- `<scenario>.truth.json`, the manifest.

| Flag | Meaning |
|---|---|
| `-out` | Existing directory for the new files. Required. |
| `-scenario` | Generate only the named scenario. Without it, every scenario except `hierarchy-traffic-full` is generated. |

Files are created exclusively. If a target file already exists the generator stops with a `file exists` error and does not overwrite it, so each run needs an empty directory. An unknown scenario name stops with `unknown synthetic scenario`.

To generate one scenario:

```sh
/tmp/synthetic -out /tmp/fixtures -scenario nat-gateway
```

Output is reproducible: the same scenario always produces the same capture and manifest.

## Scenarios

| Scenario | What it contains |
|---|---|
| `routed-subnets` | Three routed subnets at different depths, without source NAT. |
| `translated` | A branch router translates a private host to `10.1.0.42` before the observed link. |
| `routed-host` | A routed host has a more-specific `/32` route, with no address translation. It produces the same observed packets as `translated`, so the two cannot be told apart from the capture alone. |
| `nat-gateway` | A NAT gateway at `10.10.0.77` inside `10.10.0.0/24` translates hosts with mixed initial TTLs. A routed `10.20.0.0/24` sits one hop deeper. |
| `return-traffic` | Routed subnets with inbound return traffic at ten times the outbound volume, inbound SYNs to `10.1.0.10`, and ARP from both gateways. |
| `hierarchy` | Two `/8` branches with uneven fan-out and depth: 40 subnets from `/16` to `/26`, one to six prior hops, no NAT. 80 hosts. |
| `hierarchy-traffic` | The hierarchy with seeded, uneven host populations and traffic. Every subnet is active and some configured hosts are silent. No NAT. |
| `hierarchy-traffic-dense` | The `hierarchy-traffic` population with the silent hosts activated and more hosts added, for 16 active hosts per subnet. No NAT. This is the scenario shown in the [introduction](../introduction.md). |
| `hierarchy-traffic-full` | The hierarchy with every usable address on each source subnet sending three packets, about 285,000 hosts. No NAT. Generated only on request. |
| `server` | Captured on a server at `192.0.2.10`: the 40-subnet hierarchy connects through one gateway, three local clients connect directly, and the server replies. No ARP is captured. Used to exercise [server mode](../user-guide/capture-modes.md). |

The seeded scenarios (`hierarchy-traffic`, `hierarchy-traffic-dense`, `hierarchy-traffic-full`) record their random seed in the manifest. The others are fixed by construction.

### `hierarchy-traffic-full` is opt-in

A plain `synthetic -out <dir>` run skips `hierarchy-traffic-full`. It is generated only when you select it:

```sh
mkdir -p /tmp/fixtures-full
/tmp/synthetic -out /tmp/fixtures-full -scenario hierarchy-traffic-full
```

It is skipped by default because of its size. In one run it produced a 63 MB capture and a 145 MB manifest, and evaluating it analyses roughly 285,000 source addresses.

## Manifest contents

The manifest is a JSON document. Top-level fields:

| Field | Meaning |
|---|---|
| `scenario`, `description` | Scenario name and a one-sentence description. |
| `capture_link` | The link (`from`, `to`) where the capture point sits. |
| `upstream_mac` | MAC address of the upstream gateway the capture should identify. |
| `previous_mac` | MAC address of the default previous hop. |
| `links` | The network graph: pairs of connected devices. |
| `sources` | One entry per configured host (below). |
| `has_source_nat` | Whether any source address is translated before the capture point. |
| `routes` | Routed prefixes and the router that owns each (`router`, `routed_prefix`). Not present in every scenario. |
| `capture_links` | Extra capture links, present in the hierarchy scenarios. |
| `seed` | Random seed, for seeded scenarios only. |
| `inbound` | Internet-originated traffic toward internal hosts: source, destination, observed TTL, packets and whether it opens a connection. `return-traffic` only. |
| `previous_hop_arp_address` | Address the previous hop advertises by ARP. `return-traffic` only. |
| `server_capture` | Present when the capture is taken on a server: the server address and any local clients (MAC, address, packets). `server` only. |

Each entry in `sources` records:

| Field | Meaning |
|---|---|
| `host` | Host name in the model. |
| `configured_subnet` | The subnet the host is configured in. |
| `original_address`, `observed_address` | The host's own address and the address seen on the wire. They differ when `source_translated` is true. |
| `path_to_upstream` | Devices from the host to the upstream gateway. The number of prior hops is the path length minus two. |
| `initial_ttl`, `observed_ttl` | TTL the host sent and TTL seen at the capture point. |
| `packets` | Packets the host sends. Zero marks a silent host. |
| `source_translated` | Whether the observed address was translated. |
| `previous_mac` | Previous-hop MAC for this host, when it differs from the top-level value. |
| `activity` | A label for how often the host sends. |

The manifest describes the network goatherd is trying to recover. It is not itself part of goatherd's output.

## Analysing a generated capture

Any generated pcap can be analysed like a real one:

```sh
goatherd standalone --pcap /tmp/fixtures/hierarchy-traffic-dense.pcap
```

To compare the result with the manifest, use the [evaluator](evaluator.md).
