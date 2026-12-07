# Reports and inventory

Retrieving per-capture-point reports and the consolidated address inventory from a running coordinator, and how far the inventory can be trusted.

Both commands connect to the coordinator as clients over mutual TLS. They do not stop the coordinator or disturb the collectors streaming to it. Each needs `--coordinator host:port`. TLS options work as they do for every other command: supply `--tls-cert`, `--tls-key` and `--tls-ca` together to use PEM files, or supply none to use the credentials embedded in a binary built by `make deploy`. See [Deployment](deployment.md) and [TLS](tls.md).

```sh
# With a deployment binary (embedded credentials)
build/deployment/goatherd-sensor mapper reports   --coordinator coordinator.example:8432
build/deployment/goatherd-sensor mapper inventory --coordinator coordinator.example:8432

# With explicit PEM files
goatherd mapper reports --coordinator coordinator.example:8432 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem
```

## `mapper reports`

```text
goatherd mapper reports --coordinator host:port [--evidence] [--tls-cert F --tls-key F --tls-ca F]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--coordinator` | string | none | Coordinator `host:port`. Required. |
| `--evidence` | bool | `false` | Return the full diagnostic evidence instead of summaries. |
| `--tls-cert`, `--tls-key`, `--tls-ca` | string | none | PEM files. All three or none. |

The output is one JSON array with one element per capture point, sorted by capture point name. With no capture points it is `[]`. Each element has these fields:

| Field | Meaning |
|---|---|
| `capture_point` | The name the collector registered with. |
| `report` | The discovery report for this capture point. Present only when inference succeeded. A summary by default, the full report with `--evidence`. |
| `error` | Why no report is available yet, for example because no upstream gateway could be selected. Present only when inference failed. |
| `stream_status` | `active`, `completed` or `disconnected`. See [Lifecycle](lifecycle.md). |
| `stream_error` | The error that ended the stream. Present only after a failed stream. |
| `capture` | The latest capture-quality snapshot from the collector, when one has arrived. |

An element with `error` and no `report` is normal early in a capture, before enough traffic has arrived. Rerun later. A report reflects the evidence the coordinator holds at that moment, which can trail the wire by several seconds (see [Overview](overview.md#report-lag)).

The coordinator writes the same array to standard output when it exits on SIGINT or SIGTERM. `goatherd mapper --evidence` makes that shutdown dump use the full evidence, as `mapper reports --evidence` does.

The array is transferred as a stream of messages of at most 64 KiB, so its size is not limited by gRPC's per-message receive limit. The coordinator still builds the whole result in memory before sending it. If the transfer fails, the command returns an error, and any output already written is partial.

## `mapper inventory`

```text
goatherd mapper inventory --coordinator host:port [--tls-cert F --tls-key F --tls-ca F]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--coordinator` | string | none | Coordinator `host:port`. Required. |
| `--tls-cert`, `--tls-key`, `--tls-ca` | string | none | PEM files. All three or none. |

The command has no `--evidence` flag. It is a separate, more detailed view of the addresses seen, not a summary report. The output is one JSON object with three top-level fields.

| Field | Contents |
|---|---|
| `addresses` | Every distinct IPv4 address seen across all capture points, in numeric order. Each entry has `address` and a `sources` list with one element per capture point that saw it. |
| `capture_points` | One entry per capture point, in name order, with its stream and quality state and its own evidence. |
| `candidate_prefix_tree` | A grouping of the distinct addresses from all capture points, with `candidate_prefix` and `distinct_observed_addresses` per node. It carries no packet counts. |

Each element of `sources` has the `capture_point` name, the `arp_macs` seen associated with that address, and `destination_macs`. Each destination entry has a `mac`, the `packets` sent to it, and `toward_selected_upstream_packets`, the part of those packets sent toward the capture point's selected upstream MAC and not addressed to a known ARP address of that MAC.

Each element of `capture_points` has:

| Field | Meaning |
|---|---|
| `capture_point`, `stream_status`, `stream_error`, `capture` | As in `mapper reports`. |
| `selected_upstream_mac` | The configured or inferred upstream MAC, when there is one. |
| `inference_error` | Why inference failed for this capture point, if it did. |
| `candidate_prefix_tree` | Enclosing CIDRs for this capture point's addresses, with `ipv4_source_packets` and `distinct_observed_addresses` per node. |
| `previous_hops` | Source addresses, candidate prefixes and TTL evidence grouped by previous-hop Ethernet MAC. |
| `unknown_previous_hop_packets` | Accepted IPv4 observations with no usable source MAC. |
| `hop_layers` | The hop layers from the report, when inference succeeded. |

Addresses appear in the inventory even when gateway inference fails for their capture point. The inventory is assembled while collectors keep sending, so it is a live snapshot and not an atomic one across capture points. As with reports, the output is streamed in chunks, is built in coordinator memory first, and is partial if the transfer fails.

## What the inventory is not

**Inventory entries are observations. They are not a list of internal hosts.** An address is included when it appeared as an IPv4 source address or as an ARP sender address. No filter for private or public ranges is applied. The list can therefore contain:

- addresses from inbound traffic, which belong to remote networks;
- addresses of gateways and other routers;
- addresses translated by NAT, where many hosts appear as one;
- addresses reused in different networks, so one address under two capture points is not shown to be one host or one address realm.

Caveats:

- Tree nodes are enclosing CIDRs derived from the observed addresses. They are not verified subnet boundaries and they are not recommendations to scan a whole range. A broad node can contain mostly unobserved space.
- A missing address is not evidence that the address is unused.
- Destination counts toward the upstream are zero when no gateway was selected. That does not show that no traffic left the network. Without ARP from the gateway, traffic addressed to the gateway cannot be excluded from the count.
- Packet counts are per capture point and are not de-duplicated across capture points. Per-capture-point tree packet counts cover IPv4 source observations only, while ARP-only addresses still appear in the tree.
- A `previous_hops` group is evidence of a previous Ethernet hop. It is not proof of a router. Directly attached hosts, bridges, proxying and NAT can produce the same observation.

Review the evidence before acting on it, and scan only address space you are authorized to scan.
