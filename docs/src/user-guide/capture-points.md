# Capture points

Where to capture so goatherd sees the traffic it needs, and which captures cannot work.

## What goatherd needs to see

goatherd compares the source addresses of IPv4 packets that are forwarded toward the upstream gateway, and uses their TTLs as evidence of how many hops each packet had already crossed. A capture point is useful only if it sees Ethernet frames that carry that forwarded traffic. In particular it needs:

- frames addressed to the gateway's MAC, from hosts and from routers behind the gateway's downstream side;
- the TCP connection openings (SYN without ACK) among them, because these identify the gateway (see [Gateway selection](gateway-selection.md));
- ideally the gateway's ARP traffic, which corroborates the choice and lets goatherd exclude packets addressed to the gateway itself.

Only IPv4 over Ethernet is read. IPv6 and non-Ethernet captures are not supported.

## Where to place the capture point

Good positions are those where the traffic of many hosts crosses one link on its way to the gateway:

- a mirror (SPAN) port on the switch that carries the gateway's traffic, or a mirror of the gateway's own port;
- a network tap on the link between the downstream network and the gateway;
- a host that sits in line on that path, such as a bridge or firewall.

A single point can only describe what passes through it. Hosts that never send traffic past this point, or that reach the gateway by another path, do not appear.

## A normal host interface is usually not enough

On a switched network an ordinary host receives only broadcast, multicast and its own unicast frames. Running goatherd on a workstation interface therefore shows that workstation's traffic, and the report describes one host instead of a network. Live capture uses promiscuous mode, but promiscuous mode cannot show frames the switch never delivers to that port. A network view needs the traffic mirrored to the capture port.

Live capture also normally needs elevated privileges. See [Live capture](../getting-started/live-capture.md).

## Capturing on a server

A capture taken on a server sees only the clients that connect to it, not the traffic of a whole network. goatherd handles this separately: it detects the situation from the captured frames, or you select it with `--server`. See [Capture modes](capture-modes.md).

## Checking that a capture is usable

If the capture point does not see forwarded traffic, the report cannot select a gateway. The usual signs are an error such as `no upstream candidate: no outbound TCP SYN observed`, or a capture-quality section showing few or no packets with usable evidence. [Reading reports](reading-reports.md) explains these fields. If the traffic is present but the gateway cannot be chosen automatically, name it with `--upstream-mac`.

## Distributed capture

Several capture points can feed one coordinator. Each keeps its own evidence, so every point needs the same placement consideration: it must see the traffic forwarded toward its own upstream. See [Distributed capture](../distributed/overview.md).
