# Subnet hierarchy

The `subnet_hierarchy` of a report: `range`, `subnet` and `host` nodes, how `depth` and `depth_weight` are derived, and the flags `boundary_source_observed` and `embedded_small_networks`.

The hierarchy is built for each previous Ethernet hop (see [Reading a report](reading-reports.md)). It is a set of candidate logical networks inferred from hop-depth evidence. It is not a verified routing table. The construction is described in [How inference works: hierarchy](../inference/hierarchy.md).

This excerpt is from `synthetic-data/hierarchy-traffic-dense.pcap`:

```text
Previous Ethernet hop 02:00:00:00:00:02 (may be a host): 10.0.0.0/10 (368 distinct source IP addresses; 2024 packets)
  Subnet hierarchy (depth = estimated prior hops of the shallowest sources; weight = depth separation from sibling):
    10.0.0.0/10 range, depth 1, weight n/a, 368 distinct source IP addresses (hops:sources 1:16 2:48 3:112 4:160 5:32)
      10.0.0.0/16 subnet, depth 1, weight 1.00, 16 distinct source IP addresses (hops:sources 1:16)
      10.16.0.0/14 range, depth 2, weight 1.00, 176 distinct source IP addresses (hops:sources 2:16 3:48 4:80 5:32)
        10.16.0.0/16 subnet, depth 2, weight 1.00, 16 distinct source IP addresses (hops:sources 2:16)
        10.17.0.0/16 range, depth 3, weight 1.00, 144 distinct source IP addresses (hops:sources 3:32 4:80 5:32)
          10.17.0.0/19 subnet, depth 3, weight 1.00, 32 distinct source IP addresses (hops:sources 3:32)
          10.17.64.0/22 subnet, depth 4, weight 1.00, 64 distinct source IP addresses (hops:sources 4:64)
          10.17.128.0/20 range, depth 4, weight 0.67, 48 distinct source IP addresses (hops:sources 4:16 5:32)
            10.17.128.0/24 subnet, depth 4, weight 1.00, 16 distinct source IP addresses (hops:sources 4:16)
            10.17.136.0/25 subnet, depth 5, weight 1.00, 32 distinct source IP addresses (hops:sources 5:32)
        10.18.0.0/24 subnet, depth 3, weight 0.80, 16 distinct source IP addresses (hops:sources 3:16)
      10.32.0.0/11 range, depth 2, weight 0.25, 176 distinct source IP addresses (hops:sources 2:32 3:64 4:80)
...
```

Each node is one line in text output. In JSON it is an object in `subnet_hierarchy`, with deeper nodes in `children`.

## Node kinds

`kind` is one of three values.

| Kind | Meaning |
|---|---|
| `range` | An address range that contains a deeper network. Its sources are at more than one depth, and the shallowest depth is a TTL step above its children. |
| `subnet` | A network whose sources are all at a single depth. goatherd positions it as one subnet. |
| `host` | A single source address. There is no evidence for the size of its network. |

In the excerpt, `10.0.0.0/10` is a range at depth 1 that contains several deeper ranges and subnets. `10.0.0.0/16` is a subnet: its 16 sources all sit at depth 1.

A subnet is found by elimination. A candidate CIDR is ruled out if a source was seen at its network or broadcast address, and the next larger aligned prefix is tried. Only if every candidate is ruled out is the group split into its halves. For this reason a subnet's prefix can be wider than the smallest prefix covering its sources.

## Depth

`depth` is the estimated number of prior hops of the node's shallowest sources. Each TTL step corresponds to one logical gateway between the node and the capture point. A child of a range with a larger `depth` than its parent sits behind one or more additional gateways.

`depth_evidence` (text: `hops:sources`) lists the distinct source addresses at each estimated hop count. `10.17.0.0/16` above has `3:32 4:80 5:32`: 32 sources at three hops, 80 at four and 32 at five. A range has several entries, and a subnet has one.

Only distinct source addresses are counted. Packet counts play no part.

## depth_weight

`depth_weight` measures how well the split between a node and its sibling is supported by depth evidence. It is the total variation distance between the two distributions of sources over depth:

- `0.00`: the two halves have identical depth distributions, so the split says nothing about depth.
- `1.00`: the halves have no depth in common, which is the strongest support.

In the excerpt, `10.0.0.0/16` has weight `1.00` and `10.18.0.0/24` has `0.80`. `10.17.128.0/20` (`0.67`) and `10.32.0.0/11` (`0.25`) are weaker, because their sibling halves overlap in depth. The top node of each previous hop has no sibling, so its weight is `n/a` (the field is absent in JSON). A low weight means the boundary rests on little depth evidence.

## boundary_source_observed

`boundary_source_observed` is `true` when a source was seen at the node's network or broadcast address (text: `; boundary source observed`). Such an address cannot normally be a host source in that CIDR, so the prefix as drawn is doubtful. goatherd first tries to widen a subnet to the next aligned parent that has no boundary source, and the flag is cleared when this works. When it stays `true`, the prefix is the best grouping but contradicted by an observed address. The flag is never set on `host` nodes, because a /32's own address is both network and broadcast.

## embedded_small_networks

`embedded_small_networks` lists deeper source groups that sit inside a subnet's address range but span only a `/30` or finer. Point-to-point links, loopbacks and routed host addresses look like this. They are too small to count as a TTL step, so goatherd keeps the node a `subnet` and records them instead of splitting it into a range. Each entry has `candidate_prefix`, `estimated_prior_hops` and `distinct_source_addresses`.

From the `routed-host` fixture:

```text
10.1.0.0/24 subnet, depth 1, weight 0.67, 3 distinct source IP addresses (hops:sources 1:2); embedded small networks 10.1.0.42/32 (hops 2)
```

The `/24` subnet has two sources at depth 1. The address `10.1.0.42` is at depth 2, so it appears to be routed behind another gateway, but a single address is not enough evidence for a separate subnet.

## NAT leads in the hierarchy

Nodes of kind `subnet` and `host` can also carry `possible_nat_gateways`, the NAT leads whose address falls inside them. See [Reading a report](reading-reports.md#nat-leads).

## Limits

See [Trust and failure modes](trust.md).
