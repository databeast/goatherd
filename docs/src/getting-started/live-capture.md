# Live capture

Capturing from a Linux interface, granting the executable `CAP_NET_RAW` and nothing more, and revoking it afterwards.

## Running a live capture

Pass the interface to `standalone`. SIGINT (Ctrl+C) or SIGTERM stops the capture and produces the report:

```sh
goatherd standalone --interface eth0
```

The report is produced only at that point. There is no interim output, and a crash or SIGKILL loses everything observed. Live capture transmits nothing; what it exposes on the capture host is listed in [Operational footprint](../footprint.md#live-capture).

## Promiscuous mode

Live capture puts the interface in promiscuous mode. Normally a network card passes up only frames addressed to its own MAC address (plus broadcast and subscribed multicast). In promiscuous mode it passes up every frame it receives, which goatherd needs in order to see traffic between other hosts and the gateway.

Promiscuous mode only helps if the frames actually reach the interface. The capture point must see traffic forwarded toward the upstream gateway. A host on an ordinary switched port may see only its own traffic and broadcasts. To see more, capture on the gateway itself, on a mirror (SPAN) port, or on a network tap.

IPv6 and non-Ethernet captures are not supported.

## Required privileges

Opening a raw capture handle needs elevated privileges. goatherd can run as root, but on Linux it is safer to grant the executable `CAP_NET_RAW` alone and run it as a normal user.

Offline analysis of pcap files does not need any capture privilege.

## Managing the capability with Make

Three Make targets wrap `setcap` and `getcap`. They require those tools (the `libcap2-bin` package on Debian and Ubuntu).

| Target | Effect | Needs privilege |
| --- | --- | --- |
| `make capture-grant` | Grants `CAP_NET_RAW` to the executable | Yes |
| `make capture-status` | Shows the file capabilities currently set | No |
| `make capture-revoke` | Removes all file capabilities from the executable | Yes |

```sh
sudo make capture-grant
make capture-status
sudo make capture-revoke
```

The targets act on `build/goatherd`, the output of `make static`, by default. For `make build` output pass `CAPTURE_BINARY=src/goatherd`; for a deployed copy pass its path:

```sh
sudo make capture-grant CAPTURE_BINARY=/usr/local/bin/goatherd
make capture-status CAPTURE_BINARY=/usr/local/bin/goatherd
```

Run `capture-status` after granting to confirm the capability. Run it again if a capture fails with a permission error, since the capability can be lost (see below).

## Scope of CAP_NET_RAW

> **Caution.** A file capability applies to the executable, not to a person. `CAP_NET_RAW` lets **any user who is allowed to run the binary** capture raw packets on the host.

- Restrict execute permission on the binary to users you trust to capture traffic.
- Grant the capability only on the host and filesystem where the binary is deployed.
- Rebuilding, copying, or replacing the executable can remove the capability. Check with `make capture-status` and grant again if needed.
- Run `make capture-revoke` when the host no longer needs to capture.

Containers are separate. They need their own runtime capability configuration and may be limited by security policy. A file capability cannot override the container's capability bounding set.
