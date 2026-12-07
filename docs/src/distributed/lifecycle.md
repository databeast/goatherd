# Capture point lifecycle

Capture point naming, per-stream status, and how long evidence is retained.

## Naming a capture point

Every collector must pass `--capture-point NAME`. A collector without it exits with `--capture-point is required` before it connects. The coordinator accepts a name when:

- it is not empty or only whitespace;
- it is at most 256 bytes long;
- no other capture point has registered it during this coordinator run.

A registration that breaks one of these rules is rejected, and the collector reports the coordinator's error. Names are compared exactly, byte for byte, and are not trimmed, so `sensor-1` and `sensor-1 ` are different capture points. Reports and inventory list capture points sorted by name.

Choose names that identify the place and not the process, such as `edge-london` or `vlan20-span`. The name is the only label on the evidence, and it appears in every report and in each address's `sources` list in the inventory. Two collectors that watch the same link under different names are counted as two separate capture points, and nothing merges their evidence.

A name cannot be reused during a coordinator run, even after its collector has gone. A collector that restarts needs a new name, for example `edge-london-2`. Older evidence under the old name stays in the output.

## Stream status

Each capture point has a `stream_status` in `mapper reports` and in the inventory's `capture_points`.

| Status | Meaning |
|---|---|
| `active` | The collector's stream is open. This is the status from the moment of registration. |
| `completed` | The collector finished its capture, closed the stream, and the coordinator acknowledged it. A `--pcap` collector ends here when the file has been read. |
| `disconnected` | The stream ended without a completed handshake: the collector was killed, lost its connection, or sent invalid data. |

When a stream ends with an error, the capture point also gets a `stream_error` with the error text, such as a cancelled connection or a rejected observation.

The coordinator does not poll collectors or time out idle streams. A collector that vanishes without closing its connection can stay `active` until the network connection is torn down.

The `capture` field carries the collector's last capture-quality snapshot. Its own `status` is `starting`, `running`, `completed` or `failed`, and it also holds packet counts, libpcap counters when available, and any capture error. This status describes the capture on the collector, and is separate from `stream_status`, which describes the connection to the coordinator. A collector can have a `failed` capture while its stream is still `active`, and the reverse. Check both before trusting a report. Dropped packets in `capture` mean the evidence is incomplete.

## Lifetime of evidence

The coordinator keeps all evidence in memory.

- Evidence for a capture point is kept after its stream becomes `completed` or `disconnected`. Reports and inventory continue to include it.
- Nothing expires. Evidence is never trimmed, aged out or removed while the coordinator runs, so memory use grows with the number of distinct addresses, previous hops and flows observed.
- Nothing is written to disk. Stopping the coordinator discards everything, and a new coordinator starts with no capture points.
- The coordinator writes the current reports to standard output on SIGINT or SIGTERM. That dump is the only record that survives a shutdown, so capture it if it is needed. Use `mapper --evidence` for the full evidence in the dump.
- Nothing is retried. If a stream fails, the collector does not reconnect on its own and observations that were not delivered are lost.

To keep results over time, run `mapper reports` and `mapper inventory` on a schedule and store the output yourself.

The limitations are collected on the [Security](security.md) page.
