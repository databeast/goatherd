# Introduction

goatherd infers the IPv4 subnet layout and routing depth behind a gateway from passively captured traffic. It reads a pcap file or a live interface, transmits nothing onto the monitored network, and reports candidate subnets arranged by how many routers sit between each one and the capture point.

```sh
make build
src/goatherd standalone --pcap capture.pcap --format text
```

It runs standalone against one capture, or as a [distributed deployment](distributed/overview.md) in which collectors at several capture points stream to one coordinator over mutual TLS. What each mode puts on the wire and leaves on disk is listed in [Operational footprint](footprint.md).

## What a report contains

For each previous Ethernet hop, a report shows a tree of ranges, subnets and hosts, each placed at an estimated depth in prior hops. Reports also cover capture quality, how the upstream gateway was chosen, and possible NAT gateways.

## Evidence

Three kinds of evidence from packet headers drive every conclusion:

- **Source addresses.** Packets sent toward the upstream gateway carry the IPv4 addresses of the hosts behind it. goatherd counts distinct source addresses and compares which address bits they share, which gives candidate prefixes.
- **TTLs.** A packet's TTL falls by one at each router it crosses. goatherd assumes the sender started from one of the common values (32, 64, 128 or 255) and takes the difference as an estimate of prior hops. Sources at different estimated depths imply a routing step between them.
- **Previous-hop Ethernet MACs.** The Ethernet source MAC of a frame identifies the device that last forwarded it onto the capture link. Grouping sources by this MAC separates traffic that arrives through different neighbours. A previous hop is evidence of a forwarding device, not proof of a router.

The upstream gateway is itself inferred, mainly from which destination MAC receives the most TCP connection openings (SYN packets). ARP observations corroborate that choice but are not required. See [How inference works](inference/ttl.md) for the details.

## A sample report

The image below is the report for the synthetic scenario `hierarchy-traffic-dense`. Each box is a node of the inferred hierarchy, placed on a row by its estimated depth.

[![Subnet hierarchy report for the hierarchy-traffic-dense synthetic scenario](images/hierarchy-traffic-dense.svg)](images/hierarchy-traffic-dense.svg)

[Full-size report](images/hierarchy-traffic-dense.svg). The image is large; zoom to read node labels. Hovering a node shows its evidence.

This scenario is a generated capture with a known topology, so its report can be compared with the truth. It is one controlled sample. It illustrates the output and the evaluation method. It does not establish accuracy on real networks. See [Synthetic fixtures and evaluation](fixtures/catalogue.md).

## Supported captures and limits

- **IPv4 over Ethernet only.** IPv6 and non-Ethernet link types, including Linux cooked captures, are not supported. pcap and pcapng files both work. See [Engagement captures](getting-started/first-run.md#engagement-captures).
- **The capture point matters.** goatherd analyses only traffic that crosses the point where it listens. See [Capture points](user-guide/capture-points.md).
- **Results are inferences.** Prefixes are observed groupings, topology is logical, and several conditions mimic the evidence. [Trust and failure modes](user-guide/trust.md) lists each one with the report field that signals it.
- **Memory grows with traffic diversity.** Observations are aggregated in memory until the report is produced. Measured figures are in [Operational footprint](footprint.md#resource-use).
