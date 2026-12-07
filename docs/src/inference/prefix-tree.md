# Prefix tree and per-bit evidence

How observed source addresses become a candidate prefix, a tree of nested candidate prefixes and per-bit TTL counts, and the limits of each.

## Candidate prefix from variance

For each group of packets (the overall group, and each hop layer), goatherd keeps the first source address it sees as a reference address. Every further source address is XORed with the reference and the result is ORed into a cumulative variance mask. A bit set in the mask has taken both values somewhere in the group.

The candidate prefix is the narrowest CIDR block that contains the reference and every address that fits the mask: its length is the number of leading zero bits in the variance mask. The report shows `reference_address`, `variance_mask` and `candidate_prefix` together, so the derivation can be checked by hand.

Example: sources 10.1.0.5, 10.1.0.9 and 10.1.0.200 give variance `0.0.0.205`. That mask has 24 leading zero bits, so the candidate is `10.1.0.0/24`. A single address `10.1.0.5` alone gives `/32`.

The reference address is chosen after sorting observations by source address, so the result is reproducible.

One distant outlier widens the prefix. Observed sources `10.1.0.5` and `10.200.0.1` give `10.0.0.0/8`, even if almost every packet came from `10.1.0.0/24`. The prefix tree below keeps the finer structure.

## The prefix tree

The `prefix_topology` field of each group is a binary tree built from the distinct source addresses:

1. Sort the distinct addresses.
2. The node's prefix is the narrowest CIDR containing the first and last address, the same calculation as above.
3. If the prefix is a single address (`/32`), the node is a leaf.
4. Otherwise split the addresses at the first bit below the prefix that differs: those with the bit 0 form the left child and those with it 1 the right child. Each child is built the same way.

Every node reports `candidate_prefix`, `packets` and `distinct_source_addresses`. Counts cover every address under the node. Children appear in address order.

Because each node is the narrowest block around its own addresses, the tree is a record of how the observed addresses cluster, not a list of configured networks. A node named `10.1.0.0/24` means that the addresses beneath it all fall inside that block. It does not mean the block is a subnet or that unseen addresses inside it exist. The [subnet hierarchy](hierarchy.md) is derived from these trees and layers, with additional filtering.

## Per-bit evidence

In the full evidence report (`--evidence`, see [Evidence](../user-guide/evidence.md)) each group has a `bits` array of 32 entries, one per address bit. Position 0 is the most significant bit.

For each bit, goatherd counts packets by observed TTL and by the value of that address bit:

| Field | Meaning |
|---|---|
| `observed_ttl` | The TTL seen on the packets. |
| `assumed_initial_ttl`, `estimated_prior_hops` | The [TTL estimate](ttl.md), absent when no estimate was possible. |
| `zero`, `one` | Packets from sources whose address has 0 or 1 at this bit. |

Counts are packets, not addresses, so a chatty host weighs more than a quiet one. Entries are ordered by estimated hops, then initial TTL, then observed TTL, with unestimated entries last.

Reading the evidence: a bit above the prefix length has only one of `zero` or `one` non-zero, because all sources share it. A bit below the prefix length is where sources differ. If a low bit shows packets for both values at the same TTL, hosts at the same distance occupy both halves of that address range. If the values separate by TTL, sources on either side of the bit are at different distances.

## Limits

- Sources are what appear in the IPv4 source field. NAT, spoofed addresses and asymmetric traffic change what is seen.
- A prefix is the narrowest block around observed addresses. An idle part of a real subnet shrinks it, and an outlier widens it.
- Counts reflect the capture window and the capture point's view. They are one sample of traffic.
