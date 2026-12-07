# TTL estimation

How an observed IPv4 TTL becomes an estimate of prior hops, why the estimate can be wrong, and what `--max-hops` changes.

## Why TTL carries distance

A sending host sets the IPv4 TTL field to an operating-system default. Each router that forwards the packet subtracts one. A packet seen at the capture point therefore carries `initial TTL - routers already crossed`. goatherd sees only the observed value, so it has to guess the initial value.

## The estimate

goatherd assumes the sender used one of the common initial values 32, 64, 128 or 255. For an observed TTL it tries them in that order and takes the first one that meets both conditions:

- the observed TTL is not larger than the initial value, and
- the difference `initial - observed` is no more than `--max-hops`.

That difference is the estimated number of prior hops. The initial value is reported as `assumed_initial_ttl` and the difference as `estimated_prior_hops`, next to the `observed_ttl`.

Examples with the default `--max-hops 6`:

| Observed TTL | Assumed initial | Estimated prior hops |
|---|---|---|
| 64 | 64 | 0 |
| 62 | 64 | 2 |
| 125 | 128 | 3 |
| 250 | 255 | 5 |
| 57 | none | unknown (64 is 7 away) |
| 0 | none | unknown |

A TTL of 0 never gets an estimate. A TTL that is more than `--max-hops` below every candidate initial value also gets none, and its packets are counted in `unknown_ttl_packets` in the report. Those packets still contribute to the overall candidate prefix. They are left out of the per-hop layers.

## What the estimate is used for

Packets with the same estimated hop count are grouped into a hop layer. Each layer has its own candidate prefix, built from the source addresses in it (see [The prefix tree](prefix-tree.md)). The [subnet hierarchy](hierarchy.md) uses these layers to place sources at different distances from the capture point. A source at 0 prior hops has not been forwarded by a router before the capture point, so it is on the local link or is the previous-hop device itself.

## Limits

- **Initial TTL is a guess.** Hosts can use values other than 32, 64, 128 and 255. A host with a custom initial TTL is assigned the nearest listed value within range, or no estimate.
- **The smallest fitting initial value wins.** A TTL of 20 is read as initial 32 with 12 hops once `--max-hops` is 12 or more, even if the sender started at 64 and crossed 44 routers. Raising `--max-hops` widens the range in which such misreadings can happen.
- **A TTL is one path.** Packets from one source can arrive by different paths and give different counts. Each distinct observed TTL is kept separately in the evidence.
- **The estimate is a count of routers, not a measurement of subnets.** It says nothing on its own about address ranges.

## Effect of `--max-hops`

`--max-hops` is accepted by `standalone` and `collector`. It is an 8-bit value with default 6. It limits how far below an initial value an observed TTL may sit and still be accepted.

- **Lower values** reject more packets as unknown. Layers are fewer and cleaner, and more packets land in `unknown_ttl_packets`.
- **Higher values** accept more distant sources and may pair a TTL with the wrong initial value, which puts packets in the wrong layer.

The same limit also affects capture-mode detection, where an estimated hop count of 0 is used as evidence that a host originated a packet itself. See [Capture modes](../user-guide/capture-modes.md).

For a collector, the value is sent to the coordinator when the capture point registers, and the coordinator uses it for that capture point's reports.
