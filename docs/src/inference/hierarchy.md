# Hierarchy construction

How per-address hop estimates become the `subnet_hierarchy` tree: how the builder walks the address space, how it eliminates candidate subnets, and why it counts distinct source addresses and not packets.

For the meaning of each node kind and field in a report, see [Subnet hierarchy](../user-guide/subnet-hierarchy.md). This page covers how those nodes are produced. It assumes you know how a TTL becomes an estimated hop count ([TTL estimation](ttl.md)) and how addresses are grouped into a binary tree ([Prefix tree](prefix-tree.md)).

## Inputs

The hierarchy is built separately for each previous Ethernet hop, using only that hop's traffic toward the selected upstream gateway. For each estimated depth (prior hop count) goatherd has a prefix tree of the distinct source addresses seen at that depth. The builder combines these with the prefix tree of the hop's traffic as a whole and with the NAT leads for that hop (see [NAT leads](nat.md)).

Traffic with no previous-hop MAC, or with a TTL that cannot be estimated within `--max-hops`, has no depth and is not placed in any hierarchy.

## Walking the tree

The builder starts at the top of the hop's prefix tree and works down. At each tree node the next address bit splits the node into a zero half and a one half. The builder counts the distinct sources at each estimated depth in each half. Comparing the two halves is the TTL evidence for that bit, conditioned on the prefix above it.

`depth_weight` summarises the comparison. It is the total variation distance between the two halves' distributions of sources over depth. It is 0 when the bit says nothing about depth and 1 when the halves share no depth.

Each node is then classified:

1. If the node holds sources at one depth only, it is a single network. The builder looks for the CIDR that represents it (see the next section) and emits a `subnet`.
2. If the node holds sources at several depths, and its shallowest depth is deeper than that of the enclosing range, a TTL step has occurred. The node becomes a `range`, and the builder recurses into its two halves with this range as the new enclosing range.
3. If the node holds several depths but its shallowest depth equals the enclosing range's depth, no new step starts here. The node is transparent: it produces no node of its own, and its halves are processed in its place.
4. A node that is a single address becomes a `host`. A single address gives no evidence about the size of its network.

The rule that a new range needs a step in the shallowest depth is what makes the topology logical. Address space at one depth with no further step is one network, however many tree nodes it spans.

## Subnet elimination

A group of sources at one depth is a candidate subnet. The builder does not shrink it to the smallest block that covers the observed addresses and then split it further. It works by elimination:

1. Start with the prefix of the tree node.
2. A prefix whose network address or broadcast address was observed as a source is ruled out. A host cannot normally use those addresses, so an observed source there shows the prefix is not the real network.
3. When a prefix is ruled out, try the next larger aligned parent. The parent must stay inside the enclosing range and must contain no source other than those already in the group.
4. The first prefix that survives is the subnet.
5. Only if every candidate is ruled out does the builder give up on one network and split the node into its two halves, treating them as separate networks.

Two consequences follow.

- **An uncontradicted node is never split.** Hosts that send traffic in one half of a `/24` and not the other say nothing about whether the halves are separate networks. Missing traffic is not evidence of a boundary, so the node stays one subnet.
- **More traffic can only contradict a boundary.** Within one depth, observing one more source can rule out a prefix but cannot make a ruled-out prefix viable again. This does not make the whole result monotonic: new sources at other depths can create or remove TTL steps.

If no surviving parent exists, the node keeps its own prefix and the flag `boundary_source_observed` stays `true`. The result is the best available grouping, contradicted by an observed address.

### Embedded small networks

A deeper group of sources inside a subnet can look like a TTL step. If the group spans a `/30` or finer, and lies inside the span of the shallowest sources, goatherd does not treat it as one. Point-to-point links, loopbacks and routed host addresses are common at that size, and they are too small to count as a depth of their own. The node stays one subnet and records the group in `embedded_small_networks`.

Larger deeper groups still start a range.

## Why only distinct source addresses are counted

Every count in the construction is a count of distinct source addresses. Packet counts are never used, in the depth evidence, in `depth_weight` or when a node is split.

The question the hierarchy answers is how many separate addresses sit at which depth. Packet counts answer a different question, how much each address sent. Using them would let one chatty host outweigh dozens of quiet hosts in the same network, and would let a bulk transfer move a boundary. Volume depends on what happened to be sent during the capture, while the address set is the property of the network that the hierarchy tries to describe. Counting distinct addresses also makes the result independent of capture length and of how often a given host sends.

The reports still show packet counts for context, such as in the summary line of a previous hop. They do not affect the hierarchy.

## Limits

See [Trust and failure modes](../user-guide/trust.md), which also covers how accuracy falls with depth.
