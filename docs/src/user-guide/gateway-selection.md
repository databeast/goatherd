# Gateway selection

How goatherd selects the upstream gateway MAC, where the evidence appears in a report, and overriding the choice when selection fails.

This page describes span mode, the default for a capture point that sees forwarded traffic. In server mode the capture host and gateway are chosen differently; see [Capture modes](capture-modes.md).

## Why SYN packets

Browsers do not serve and servers do not browse, so on a typical client network most TCP connection openings flow outward, toward the default gateway. Where that does not hold, see [When selection picks wrong](#when-selection-picks-wrong). goatherd counts packets that are TCP SYN without ACK, grouped by destination MAC. Download volume and other return traffic have no effect on the choice. A gateway that sends large amounts of data back to clients does not win on that basis.

## How a candidate is scored

1. Every SYN packet adds one to the count of its destination MAC.
2. A SYN is skipped if its destination IP is one of the addresses that MAC advertised in ARP. Such a packet is addressed to the device itself, not forwarded through it.
3. The MAC with the highest count is selected.

Each candidate appears in the report under `upstream_candidates` with its `mac`, `outbound_syn_packets` and `arp_advertised`.

## ARP corroboration

An ARP packet counts only when its sender MAC matches the Ethernet source and it advertises an IPv4 address from a unicast MAC. A candidate that advertised at least one address is marked `arp_advertised`, and those addresses are listed as `upstream_arp_ips` for the selected gateway.

ARP is not required. It does two things:

- it breaks a tie in favour of the ARP-advertising candidate (see below);
- it lets goatherd exclude traffic addressed to the gateway's own IPs, as in step 2 above.

Without an observed ARP association for the gateway, packets sent directly to the gateway cannot be excluded.

## Ties

Candidates are ranked by SYN count, then ARP status. Equal counts are resolved when exactly one of the tied candidates advertised via ARP. Selection fails with `upstream candidates are tied; specify --upstream-mac` when the top two candidates have the same SYN count and the same ARP status, whether both advertised or neither did.

Selection also fails with `no upstream candidate: no outbound TCP SYN observed; specify --upstream-mac` when the capture has no qualifying SYNs. That usually means the capture point does not see forwarded traffic; see [Capture points](capture-points.md).

Both failures leave the report with `capture` and `inference_error` only, and the command exits with status 0. See [Exit status](../reference/commands.md#exit-status).

## Overriding with `--upstream-mac`

`standalone` and `collector` accept `--upstream-mac` with a MAC address in the usual colon form:

```sh
goatherd standalone --pcap capture.pcap --upstream-mac 02:00:00:00:00:01
```

The given MAC is used instead of detection, and the report's `selection` field says `configured` rather than `observed`. The candidate list is still reported, showing how the configured MAC compares. A malformed, multicast or all-zero address is rejected before the capture is read, with `invalid unicast Ethernet upstream MAC` and exit status 1.

Use the override when a tie or missing SYNs stop selection, or when you know the gateway and want to avoid depending on traffic mix. With `--server`, `--upstream-mac` instead names the capture host.

## When selection picks wrong

The SYN count is a proxy for "the device hosts connect out through". It misleads when:

- **Inbound connections dominate.** Connections from outside to internal servers carry SYNs addressed to the downstream router or the server's own MAC. If they outnumber outbound connection attempts in the capture, that MAC wins.
- **Hosts mostly talk to a local server.** SYNs to a server on the capture segment count for the server's MAC unless that server advertised the destination address in ARP during the capture.
- **More than one gateway carries outbound traffic.** Only the MAC with the most SYNs is analysed. Traffic through the other gateways is dropped from the report and appears only in `upstream_candidates`.
- **The capture is one-way inbound.** There are no outbound SYNs, and nothing is forwarded toward the gateway to analyse.

Signs of a wrong choice: a runner-up in `upstream_candidates` with a count close to the winner; `arp_advertised` false on the winner when another candidate has it; `forwarded_packets` much lower than `ipv4_packets`; or a hierarchy holding only a handful of addresses. Rerun with `--upstream-mac` set to the expected gateway and compare. For several gateways, run once per gateway MAC.

## What follows from the choice

The selected MAC defines the traffic goatherd analyzes: packets addressed to it, excluding those sent to its ARP-advertised addresses. A wrong gateway gives a wrong picture; `selection`, `upstream_candidates` and `upstream_arp_ips` in the report show how it was chosen. See [Reading reports](reading-reports.md).
