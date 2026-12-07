# NAT leads

How a NAT lead is produced, how it changes the hierarchy, and which conclusions it does and does not support.

## How a lead is found

goatherd looks for a single source address whose packets, in one previous hop's traffic toward the selected upstream, show more than one of either:

- **Estimated depth.** The address appears at two or more different prior hop counts.
- **Assumed initial TTL.** The address appears under two or more of the starting TTLs goatherd considers (32, 64, 128 and 255). See [TTL estimation](ttl.md).

Either is enough. Packets whose TTL cannot be estimated within `--max-hops` are ignored.

The pattern is what a NAT gateway produces. The gateway's own packets leave with its own initial TTL and arrive at one depth. Packets translated from hosts behind it keep the same source address, but they were sent by hosts with their own initial TTLs and they have crossed more hops. One address then appears at two depths, two initial TTLs, or both.

In the `nat-gateway` synthetic fixture, the gateway `10.10.0.77` sends its own traffic and translates hosts with initial TTLs of 64 and 128. The report line is:

```text
10.10.0.0/24 subnet, depth 1, weight 1.00, 7 distinct source IP addresses (hops:sources 1:7); possible NAT gateway 10.10.0.77 (hops 1,2; initial TTLs 64,128)
```

A lead reports the address, its estimated depths (`estimated_prior_hops`) and its assumed initial TTLs (`assumed_initial_ttls`). It is stored on the `subnet` or `host` node whose prefix contains the address, in `possible_nat_gateways`.

## How a lead affects the hierarchy

An address that appears at several depths would otherwise count once at each. The translated depths are not the gateway's position, and they would create a TTL step inside the gateway's own subnet that does not exist.

To avoid this, the builder counts a lead address only at its shallowest depth, the closest estimate of the gateway's own position. The deeper depths are removed from the per-depth counts of every node containing the address. In the example above, the `/24` stays a single-depth subnet at depth 1. Without the adjustment, the extra depth-2 observation of `10.10.0.77` would have made it look as if the subnet held deeper sources.

A lead whose depths are the same and differ only in initial TTL changes nothing in the depth counts, and is only reported.

## What a lead establishes

- One source address was observed under more than one estimated depth, or more than one assumed initial TTL.
- The address was observed in the traffic of that previous hop toward the upstream.

## What a lead does not establish

- **It does not confirm NAT.** Other situations give the same signal: several hosts sharing an address, a host whose TTL changes, a proxy that forwards requests with its own address, and asymmetric routing that sends some packets over a longer path.
- **It does not locate the hosts behind the gateway.** goatherd sees only the translated source address. The hosts' real addresses and networks are not observed.
- **It does not count the translated hosts.** The number of hosts behind an address cannot be recovered from TTL evidence.
- **Absence of a lead does not show absence of NAT.** A gateway whose translated traffic arrives at the same depth with the same initial TTL, or one that is seen only translating, leaves no trace. The `routed-host` fixture and a source-NAT fixture produce identical observations, so neither is flagged. In that case a single deeper `/32` is reported as an embedded small network and not as NAT.
- **It does not appear on `range` nodes.** Leads are attached only to `subnet` and `host` nodes.

Treat a lead as a hint to check the network, not as a finding. The introduction lists the other conditions that can mimic the evidence ([Introduction](../introduction.md)).
