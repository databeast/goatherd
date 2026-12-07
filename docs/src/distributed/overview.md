# Overview

How the coordinator combines collectors, how collectors batch what they send, and why a report can trail the traffic by a few seconds.

## Roles

A distributed deployment has two kinds of process, both started from the same `goatherd` binary.

- **Coordinator.** Started with `goatherd mapper`. It listens for gRPC connections over mutual TLS (default `127.0.0.1:8432`, set with `--listen`). It keeps the evidence for every capture point in memory and builds reports from it on request.
- **Collector.** Started with `goatherd collector`. It captures Ethernet traffic at one capture point, either live from `--interface` (default `eth0`) or from a file with `--pcap`, and streams what it sees to the coordinator. It does no inference itself.

Each collector must be given a unique `--capture-point` name and the coordinator address with `--coordinator`. A collector can also take the same capture-mode and upstream options as a standalone run, such as `--upstream-mac`, `--max-hops`, `--span`, `--server` and `--local-subnet`. These are sent to the coordinator when the collector registers, and the coordinator applies them when it builds that capture point's report.

```
 capture point A          capture point B
 +-----------+            +-----------+
 | collector |            | collector |
 +-----------+            +-----------+
       \  gRPC stream (mTLS)  /
        v                    v
      +----------------------+
      |  coordinator (mapper)|   one in-memory evidence set
      +----------------------+   per capture point
              ^
              | mapper reports / mapper inventory
           operator
```

Operators read results with `goatherd mapper reports` and `goatherd mapper inventory`, which connect to the coordinator as clients. See [Reports and inventory](reports-and-inventory.md).

## What a collector sends

A collector opens one `Collect` stream to the coordinator and sends, in order:

1. A registration message with the capture point name, maximum hops, optional upstream MAC, capture mode and local subnets. The coordinator rejects a registration with an empty name, a name over 256 bytes, an invalid upstream MAC, an unknown capture mode, or a name that is already registered.
2. Batches of observations: ARP associations (a source MAC and IPv4 address) and IPv4 observations (source and destination MAC, source and destination IP, TTL, and whether the packet was a TCP SYN without ACK).
3. Periodic capture-quality snapshots.

When the capture ends, the collector flushes what is pending and closes the stream. The coordinator replies with the number of observations it accepted, and the collector prints `Coordinator accepted N observations` to standard error.

## Batching

A collector does not send one message per packet. It aggregates packets in memory and sends them in batches.

- Packets with the same source MAC, destination MAC, source IP, destination IP, TTL and SYN flag are merged into one entry with a count. Repeated ARP associations are kept once per batch.
- A batch is sent when it holds 1024 distinct entries (IPv4 keys plus ARP associations).
- A batch is also sent whenever a capture-quality snapshot is sent, which happens about every five seconds during capture, and once more when the capture ends.
- The collector sends pending observations before each quality snapshot, so a snapshot never reports packets the coordinator has not yet received.

Merging loses nothing the inference uses. The coordinator applies each entry with its count, so the totals match what per-packet sending would produce. Traffic from few distinct flows produces small batches, and the batch size cap bounds collector memory. Within a batch, entries are sent in the order they were first seen.

## Report lag

Reports are not live. Two things delay them:

- **Collector side.** Observations wait in the collector's batch until it reaches 1024 entries or the next periodic flush. On a busy link the batch fills quickly. On a quiet link the five-second flush interval dominates. The interval is checked after each packet read or one-second read timeout, so a quiet link sees a delay of five to six seconds.
- **Coordinator side.** The coordinator computes a report only when `mapper reports` or `mapper inventory` asks for one, from the evidence it holds at that moment. A report therefore reflects what has been received so far, not what is on the wire now.

With `--pcap` the whole file is read and flushed at the end, so the coordinator has everything once the collector exits.

The coordinator also writes the current reports to standard output when it shuts down on SIGINT or SIGTERM. Adding `--evidence` to `mapper` includes the full diagnostic evidence in that dump.

## Limits

State is in memory only, capture point names cannot be reused within a coordinator run, and failed streams are not retried. See [Lifecycle](lifecycle.md) and [Security model and limitations](security.md#current-limitations). Building and deploying the binaries is in [Deployment](deployment.md).
