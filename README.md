# goatherd

Goatherd passively estimates downstream IPv4 address space from Ethernet traffic. It compares source addresses forwarded
to an upstream gateway and uses observed TTLs as evidence of prior hops.

This is a recreation and evolution of a python tool I originally created in 2009, for producing more accurate $HOME_NET var declarations for Snort IDS deployments.

Since then, modern networking has taken a broad sweep towards software-defined subnets and other layers of complexity that make the simple CIDR maps of networks-of-old and order of magnitude less accurate of a true network topology map, so goatherd remains as a demonstration of how passive inference of IP headers and stack basics can still describe the rough topology of IP networks and routing.

## Requirements

- Go (see the version in `src/go.mod`)
- libpcap development files to build with packet capture support (for Debian/Ubuntu: `sudo apt-get install libpcap-dev`)

## Build and test

From the repository root, GNU Make provides shortcuts for common tasks:

```sh
make build
make static
make test
make cover
make vet
make fmt
```

`make build` places a development executable in `src`; it does not guarantee static linking. `make static` requires
Docker with BuildKit and produces `build/goatherd`, a Linux executable with libpcap linked in and no dynamic loader or
shared-library dependencies. It builds for the Docker builder's native architecture. The build checks the ELF linkage
and runs the executable in an otherwise empty container. Live capture still requires suitable Linux capture privileges;
TLS clients also need an appropriate CA certificate available at runtime. The Docker image uses the same static build
and includes system CA certificates.

On a Linux deployment host, grant the executable packet-capture capability explicitly:

```sh
sudo make capture-grant
make capture-status
sudo make capture-revoke
```

These targets default to `build/goatherd`; set `CAPTURE_BINARY=/path/to/goatherd` to select the deployed executable.
They require `setcap` and `getcap` (provided by `libcap2-bin` on Debian/Ubuntu), and granting or removing capabilities
requires appropriate administrative privilege. `CAP_NET_RAW` permits raw packet capture for **any user allowed to run
the binary**; restrict executable access to trusted users. Apply capabilities only on the deployment host and
filesystem: rebuilding, copying, or replacing the executable may remove them. Offline pcap analysis does not need
capture privileges. Containers need their own runtime capability configuration and may also be subject to security
policies; file capabilities cannot override the container's capability bounding set.

The Go module is in `src`, so run Go commands from that directory:

```sh
cd src
go test ./...
go build -o goatherd .
./goatherd --help
```

### Synthetic topology fixtures

The test suite includes deterministic Ethernet captures with a known fabric link, router paths, configured source
subnets, packet counts, and TTLs. A routed-subnet fixture provides a no-NAT baseline. Two further fixtures produce identical
observations: one has source NAT and the other
has a routed `/32` host without NAT. Both produce the same observations, so neither is flagged as NAT: the single
deeper address is an embedded small network inside `10.1.0.0/24`. The deeper sources share a depth and are grouped;
the tests check that behavior rather than claiming that configured subnets can always be recovered from passive traffic.
The `nat-gateway` fixture places a NAT gateway at `10.10.0.77` inside `10.10.0.0/24`. The gateway sends its own
traffic and translates hosts behind it with initial TTLs of 64 and 128, so one address appears at two depths and
two initial TTLs; a routed `10.20.0.0/24` sits one hop deeper.

Generate the captures and their ground-truth JSON manifests for manual inspection:

```sh
mkdir synthetic-data
cd src
go run ./tools/synthetic -out ../synthetic-data
go run . standalone --pcap ../synthetic-data/translated.pcap --format jsonld
```

The generator refuses to overwrite existing files. Each pcap contains Ethernet frames crossing the specified
`edge`-to-`core` fabric link, including ARP from the upstream; each outbound packet is a TCP SYN opening a client
connection, which drives automatic upstream selection. The `return-traffic` fixture adds inbound downloads at ten
times the outbound volume, inbound SYNs to an internal server and ARP from `edge`, so packet volume points at `edge`
while SYN volume still selects `core`. The manifest records original and
observed source addresses, source NAT, configured subnets, paths and TTLs; the assumed initial TTL is 64.
These deliberately small fixtures are controlled examples, not a representative accuracy benchmark.

The `hierarchy` fixture adds a shared fabric with two downstream top routers advertising distinct `/8` blocks, each a
separate Ethernet source MAC. Beneath them is a jagged tree of 25 routers and 40 subnets from `/16` to `/26`: stub
regions, distribution routers with and without an access layer, several subnets on one router, and depths from one
to six prior hops, growing less regular further down. Every router has a route. Two sources per subnet, at its first
and last usable addresses, send toward the core with per-router TTL decrements. Its truth manifest records actual
routes and paths; inferred prefixes are still only observed-address groupings.
Use `go run ./tools/synthetic -out ../synthetic-data -scenario hierarchy` to generate just that fixture.
All 40 configured subnets appear in the full evidence prefix tree. Same-depth sibling routes and subnets without
boundary evidence between them are merged into one node: two region routers, two distribution routers and three
groups of subnets on one router. The hierarchy reports no false positives.

The `hierarchy-traffic` fixture uses the same topology with seed 42017: 3–12 hosts per subnet, at least one active
host per subnet, chatty and occasional senders, silent hosts, initial TTLs of 64, 128 and 255, and interleaved packets.
The truth manifest lists every configured host, including silent ones. Generate and evaluate it with:

```sh
go run ./tools/synthetic -out ../synthetic-data -scenario hierarchy-traffic
go run ./tools/synthetic-evaluate -pcap ../synthetic-data/hierarchy-traffic.pcap \
  -truth ../synthetic-data/hierarchy-traffic.truth.json > ../synthetic-data/hierarchy-traffic.evaluation.json
```

The evaluator checks source counts, previous-hop MACs, and aggregate observed TTLs against the manifest before
comparing results. For each depth it reports how many configured subnets and routes the subnet hierarchy recovers:
a node at the same depth containing exactly the prefix's observed sources counts as recovered, and exact prefix
matches are reported separately. A configured prefix's depth is the shallowest actual depth of its observed sources.
Every node that matches no configured prefix is classified: a merged-sibling node holds exactly the observed sources of
two or more sibling configured prefixes (same-depth networks the model cannot separate, a loss rather than a false
claim); any other node is a false positive. It also reports the number of contiguous fully recovered depths from the
top, the address space of hierarchy subnets and hosts outside configured subnets (the gaps inside merged nodes),
possible NAT gateway leads and how many cover translated sources, exact configured-subnet matches in the overall
evidence tree, and packet-weighted hop accuracy. The results describe this one deterministic synthetic sample, not a
general accuracy claim.

The `hierarchy-traffic-dense` fixture is a paired comparison: it retains the original topology, addresses and
traffic, activates previously silent hosts and adds randomly distributed hosts until each subnet has 16 active
sources. Additional hosts use a separate fixed random seed (42018); this changes host population as well as activity.
Generate it with `go run ./tools/synthetic -out ../synthetic-data -scenario hierarchy-traffic-dense` and evaluate
it using the same evaluator. The comparison is one controlled sample, not a general detection guarantee.

The `hierarchy-traffic-full` fixture populates every conventional usable address on those 40 source subnets,
excluding each subnet's network and broadcast addresses. Each of its 285,360 hosts sends three packets, with
initial TTLs sampled deterministically from 64, 128 and 255 and packets shuffled with seed 42019. It is an
idealized saturation baseline, not a realistic host population. Because of its size, it is generated only when
explicitly selected, not by the default all-scenarios command:

```sh
go run ./tools/synthetic -out ../synthetic-data -scenario hierarchy-traffic-full
go run ./tools/synthetic-evaluate -pcap ../synthetic-data/hierarchy-traffic-full.pcap \
  -truth ../synthetic-data/hierarchy-traffic-full.truth.json > ../synthetic-data/hierarchy-traffic-full.evaluation.json
GOATHERD_FULL_BASELINE=1 go test ./internal/synthetic -run TestFullTrafficDiscovery
```

## Development tools

The `src` module tracks development tools using Go's `tool` directive. Run them from `src` with `go tool`; the
first run may download their dependencies.

[Gremlins](https://github.com/go-gremlins/gremlins) performs mutation testing to check whether tests detect changes
to the code. For example:

```sh
go tool gremlins unleash ./internal/subnets --workers 1
go tool gremlins unleash --help
```

Omit the package path to test the whole module. Mutation testing can take considerably longer than `go test`; use
`--dry-run` to list mutations without testing them. On Windows, using a single worker can help avoid temporary-file
cleanup errors observed with parallel Gremlins runs.

From the repository root, the equivalent Make target runs against the whole module by default. Override the package
path or Gremlins flags as needed:

```sh
make mutation MUTATION_PATH=./internal/subnets GREMLINS_FLAGS="--workers 1"
```

## Run

Analyze an Ethernet capture file:

```sh
./goatherd standalone --pcap capture.pcap
```

The default report format is JSON. For a human-readable report, add `--format text`. Use `--format jsonld` for JSON-LD
with an inline context: the report is a Schema.org `Dataset`, while discovery-specific terms use the
`https://github.com/databeast/goatherd#` namespace. The namespace identifies project-defined terms; it is not a hosted
JSON-LD context or a claim that those terms are part of Schema.org. JSON-LD processors omit null values from the RDF
graph, so an unavailable TTL estimate is represented by absent properties there.

Reports summarize capture quality, gateway selection, candidate prefixes, hop estimates, and possible NAT leads.

### Subnet hierarchy

Each previous Ethernet hop's `subnet_hierarchy` is a top-down tree of posited logical networks built from its traffic
toward the selected upstream. Topology is logical: each TTL step is one logical gateway, and address space at the
same estimated depth with no further step is treated as a single network. Only distinct source addresses are
counted; packet counts are not used.

The builder walks the address prefix tree from the top. At each node the split bit's two halves are compared by
their distinct-source counts per estimated hop depth, which is the per-bit TTL evidence conditioned on the node's
prefix. A node's `depth` is the estimated prior hops of its shallowest sources, and `depth_weight` is the total
variation distance between its depth distribution and its sibling's: 0 when the bit says nothing about depth, 1 when
the halves share no depth.

- A `range` contains sources at more than one depth. A new range starts where the shallowest depth steps down from
  the enclosing range; multi-depth groupings at the enclosing range's depth are transparent.
- A `subnet` has sources at one depth. It is the smallest CIDR containing them that is not ruled out. Subnets are
  found by elimination: a CIDR whose network or broadcast address was observed as a source cannot be the network,
  so the builder tries the next aligned parent, staying inside the enclosing range and taking in no other observed
  source. Only when every candidate is ruled out is the node split into its halves. An uncontradicted subnet is
  never split, because absent boundary traffic in its halves is no evidence of two networks.
- A `host` is a single source address with no evidence of its network size.
- A deeper source group whose observed span is `/30` or finer, lying inside the span of a node's shallowest sources,
  does not make that node a range: point-to-point links, loopbacks and host routes are not worth a depth. The node
  stays one subnet and lists the group in `embedded_small_networks`.

`boundary_source_observed` marks a node whose network or broadcast address was seen as a source. Accuracy is
expected to be best at the top and to degrade with depth; more traffic can only contradict boundaries, so broader
captures refine the result.

Each estimated depth in `hop_layers` also reports its enclosing observed range. Candidate prefixes are observed-address groupings, not
verified subnet boundaries. Use `--evidence` with `standalone` to emit the full diagnostic data, including bit/TTL
counts and prefix trees, in the chosen format instead of the summary.

Render a saved standalone JSON-LD summary (not an evidence dump) as an SVG:

```sh
./goatherd svg report.jsonld > report.svg
# Or pipe a summary directly:
./goatherd standalone --pcap capture.pcap --format jsonld | ./goatherd svg > report.svg
```

The SVG begins with a radial nodegraph for each previous Ethernet sender: the sender sits at the centre with the
upstream beside it, and the hierarchy fans out from there, so branches open where networks divide. Edge widths use a
common logarithmic scale of distinct source addresses, and every node has a hover tooltip with its evidence. Paths do not assert shared or distinct intermediate routers.

After the capture context, the SVG draws each previous hop's subnet hierarchy as a tree beneath the selected
upstream and the previous sender. Each subnet and host has its own column and every range is centred over its
children, so siblings sit side by side. Rows follow a labelled depth axis: subnets and hosts sit on their depth, and a
range sits half a row above the depth it leads to. Each node shows its prefix, kind, depth (`D1`, `D2`, ...) and
distinct sources, marked `NAT?` for a possible NAT gateway and `+n small` for embedded small networks; hovering shows
its full evidence, including weight and sources per estimated depth. The canvas widens to fit wide trees. Lines represent address containment, not
physical links or packet paths. The previous Ethernet sender may be a
host, bridge, proxy or router and need not correspond to a TTL-decrementing hop. Traffic without a previous-hop MAC
or an estimated TTL is not placed in a hierarchy. NAT leads follow the hierarchy.
The command rejects unavailable-inference reports and evidence dumps.

Standalone mode uses one local mapper capture point. The local mapper keeps evidence separate per capture-point ID.

## Distributed capture

The `mapper` command runs a central gRPC coordinator. Each `collector` streams Ethernet ARP and IPv4 observations to
one named capture point; the coordinator keeps their evidence separate and runs the same discovery logic as standalone.
Collectors aggregate identical observations and send them in batches: when 1,024 distinct observations are pending,
before each capture quality update (about every five seconds), and when the capture ends. Live reports can therefore
lag a collector by up to one quality interval. Reports are computed from a snapshot of a capture point's evidence, so
building a report does not stall the observations arriving for it.
Connections require mutual TLS: the coordinator and every client need a certificate and private key, and each side must
trust the other side's certificate authority. The coordinator certificate must include the host name used by clients.

On the Linux coordinator host, create a fresh deployment using Docker and GNU Make:

```sh
make deploy COORDINATOR_HOST=coordinator.example
build/deployment/goatherd-coordinator mapper --listen 0.0.0.0:8432
# Copy build/deployment/goatherd-sensor to each sensor, then on the sensor:
./goatherd-sensor collector --coordinator coordinator.example:8432 --capture-point sensor-1 --interface eth0
# On the coordinator, use the sensor binary to retrieve reports:
build/deployment/goatherd-sensor mapper reports --coordinator coordinator.example:8432
# Retrieve the consolidated address inventory:
build/deployment/goatherd-sensor mapper inventory --coordinator coordinator.example:8432
```

`make deploy` requires a Linux host with Docker. `COORDINATOR_HOST` defaults to the build host's fully qualified
hostname, falling back to its hostname. Override it with the exact DNS name or IP the sensors will use; certificate
verification requires a match. Both static Linux
binaries contain their own identity and a shared CA certificate; sensors share one client identity. Each deployment
generates a new CA and credentials valid for 30 days after the build, with one hour of clock-skew allowance. Private keys are
generated inside a temporary in-memory container filesystem and the CA key is not retained. The output directory is
private and must not already exist, to prevent accidentally replacing another deployment; choose a fresh workspace or
remove the old deployment deliberately before building again. A failed build can leave an incomplete output directory.
Treat both binaries as sensitive because their private keys can be extracted, and restrict their distribution and
execution. For live capture on a sensor, run with suitable privilege or grant capability with
`sudo setcap cap_net_raw=ep ./goatherd-sensor`.

The regular `make build` and `make static` binaries do not embed credentials. Any binary can instead use explicit PEM
files by supplying all three TLS flags, which override embedded credentials:

```sh
# Coordinator; use an appropriate bind address for remote clients.
./goatherd mapper --listen 0.0.0.0:8432 --tls-cert server.pem --tls-key server-key.pem --tls-ca client-ca.pem

# Remote host (or add --pcap capture.pcap instead of --interface).
./goatherd collector --coordinator coordinator.example:8432 --capture-point recorder-1 --interface eth0 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem

# Retrieve current reports without stopping the coordinator.
./goatherd mapper reports --coordinator coordinator.example:8432 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem

./goatherd mapper inventory --coordinator coordinator.example:8432 \
  --tls-cert client.pem --tls-key client-key.pem --tls-ca server-ca.pem
```

Reports are JSON arrays containing the capture point name and either its discovery report or an error explaining why
one is not yet available. The coordinator also writes this array to standard output on Ctrl+C or SIGTERM. A collector
can specify `--upstream-mac` and `--max-hops`, as in standalone mode.
Use `mapper reports --evidence` for the full diagnostic dump; `mapper --evidence` does the same for shutdown output.
The `mapper inventory` command is a separate detailed address-evidence view, not a summary report.

The `mapper inventory` command retrieves a consolidated JSON address index with per-capture-point provenance.
It includes accepted IPv4 source addresses and ARP sender addresses even when gateway inference fails; no private or
public address filter is applied. These are observations, not an automatic list of internal hosts: inbound and
internal traffic, gateway addresses, NAT, and reused addresses can all appear. Review the evidence and scan only
authorized address space. A sensor's destination-MAC counts include a subset sent toward its selected upstream MAC
and not addressed to a known ARP address of that MAC. Without a selected gateway these counts are zero, not evidence
that traffic was not outbound; without gateway ARP, traffic directed at the gateway cannot be excluded. Packet counts
are per capture point, not deduplicated across sensors. ARP MAC associations are presence-only.

Each capture point has its own `candidate_prefix_tree`, including ARP-only addresses; its packet counts cover IPv4
source observations only. Tree nodes are enclosing CIDRs derived from observed addresses, not established subnet
boundaries or recommendations to scan an entire range. Broad nodes may contain mostly unobserved space. The same IP
can appear under multiple capture points without establishing that those observations are the same host or address
realm. The top-level `candidate_prefix_tree` groups the distinct address values across all sensors, not confirmed
hosts or a shared routing realm; it deliberately has no aggregated packet counts. Quality and stream state accompany
each capture point; missing observations are not proof that space is unused.
The inventory is a live snapshot, not an atomic snapshot across sensors.
Inventory and `mapper reports` are transferred as streams of bounded gRPC messages, so the complete results are not
subject to the per-message receive-size limit. Each is still assembled in coordinator memory before transmission;
large captures can consume substantial memory. If transfer fails, the command returns an error and any output already
written is partial.

IPv4 observations include the Ethernet source MAC when supplied by a current collector. Each capture point's
`previous_hops` groups source addresses, candidate prefixes and TTL evidence by this MAC. A group is evidence of a
previous Ethernet hop, **not proof of a router**: directly attached hosts, bridges, proxying, NAT and other devices can
produce the same observation. `arp_sender_matches_previous_hop` identifies an observed ARP sender association for
that source IP, not proof that the IP is directly attached. `toward_selected_upstream` contains only packets sent to
the selected upstream MAC, excluding destinations observed as that MAC's ARP addresses; other traffic remains in
`overall`. A missing upstream selection means direction is unknown, not that no outbound traffic exists. Missing
or invalid Ethernet source MACs leave previous-hop attribution unavailable for those packets.
The same address can be associated with multiple previous hops; MACs are scoped to their capture point.
`unknown_previous_hop_packets` counts accepted IPv4 observations for which no usable source MAC was available.
Standalone reports include these groups; when inference is unavailable, the standalone quality report includes the
available address and previous-hop evidence instead.

Standalone reports include a `capture` quality snapshot; coordinator entries include `capture` and `stream_status`
even when inference is unavailable. Snapshots are sent at capture start, roughly every five seconds while running,
and at completion or failure. They show the source, status, start/update times, elapsed processing time, packets
read, and decoded ARP and IPv4 packet counts. These counts do not imply that packets were usable for inference.
An active stream with an old update may indicate a stalled sensor or transport; `disconnected` means the stream
ended unexpectedly; `stream_error` contains the coordinator's reason when available. An offline capture's elapsed
time is processing time, not the original traffic's duration.

Live snapshots include libpcap's received and drop counters when available; offline captures and sampling failures
report statistics as unavailable. Libpcap counters are platform-dependent: a zero drop or interface-drop value can
also mean that counter is unsupported, so it is not proof of lossless capture. `upstream_arp_ips` and the inference
error explain whether an upstream gateway was identified; a configured gateway without observed ARP cannot exclude
traffic addressed to the gateway itself. Standalone captures with insufficient evidence still produce a quality
report containing `inference_error` instead of a network map.

Capture point names must be unique for the lifetime of the coordinator. A disconnected collector cannot resume the
same name; its accumulated evidence remains available until the coordinator exits. State is held in memory and is lost
on restart. The coordinator trusts any client certificate signed by its configured CA for both submissions and report
access; use a dedicated CA for this trusted group. The coordinator does not currently enforce per-client authorization,
automatic retries, persistence, or bounded observation storage.

Or capture live traffic, then press Ctrl+C to produce a report:

```sh
./goatherd standalone --interface eth0
```

Live capture uses promiscuous mode and typically requires elevated privileges. The capture point must actually see
traffic forwarded toward the upstream gateway; a normal switched host interface may not see other hosts' traffic.
IPv6 and non-Ethernet captures are not supported.

Automatic gateway selection follows outbound connection openings: browsers don't serve and servers don't browse, so
TCP SYN packets (SYN without ACK) flow toward the default gateway. Goatherd selects the destination MAC receiving the
most SYNs, excluding SYNs addressed to one of that MAC's ARP-advertised IPs. Download volume and other return traffic
do not affect the choice. ARP corroborates a candidate and breaks a SYN tie in its favour, but is not required. Each
candidate's SYN count and ARP status are included in the report; a remaining tie or a capture without outbound SYNs is
an error, and `--upstream-mac 02:00:00:00:00:01` selects the gateway explicitly. Without an observed ARP association,
packets addressed directly to the gateway cannot be excluded.

### Server captures

A capture taken on a server sees only the clients connecting to that server. Goatherd detects this from the captured
frames alone, so it works from pcap files without ARP or knowledge of the capturing interface. The MAC receiving the
most TCP SYNs, counting SYNs to its own addresses, is a capture host when both hold:

- its SYNs come from at least three sources and at least 95% of them go to at most four destination addresses, and
- at least 90% of the frames it sends leave from those addresses (or its ARP addresses) at zero estimated prior hops:
  it originates its own traffic, where a gateway forwards traffic that has already crossed hops.

SYN concentration alone also fits a span link whose clients all reach one remote service, so it never selects server
mode by itself. When SYNs are concentrated but the receiver sent no frames, the report keeps span mode and adds a note
suggesting `--server`. The receiver's share of all frames (`unicast_frame_share`) is reported and breaks a SYN tie.
`--server` and `--span` override detection; with `--server`, `--upstream-mac` names the capture host. The
`capture_mode` report field records the mode, whether it was configured or detected, and the evidence.

In server mode the analyzed traffic is everything addressed to the capture host from remote clients. The gateway is
the MAC delivering the most distinct source addresses to the host. Local clients are skipped, because the host knows
its own subnet: sources delivered by any other MAC at zero prior hops (or without a TTL estimate), and sources inside
any `--local-subnet` prefix, which handles flat networks. The capture host's addresses are its SYN destinations and
ARP addresses. The gateway decrements TTL, so the clients' depths are one more than on a span link at the same point.
The `server` synthetic fixture places the jagged hierarchy behind a single gateway, adds three local clients and the
server's replies, and omits ARP; its deepest clients are seven hops away, so analyze it with `--max-hops 8`.

The evidence dump includes the source-address XOR variance mask, per-bit counts by observed TTL, assumed starting TTL,
and estimated prior hops, plus common-prefix trees for the overall observations and each hop estimate. Bit position 0
is the most significant IPv4 bit. Starting TTLs of 32, 64, 128 and 255 are considered; `--max-hops` sets the maximum
distance from a starting TTL (default 6). TTLs outside this range remain in the overall evidence with no hop estimate.

Prefix tree nodes are **candidates based on observed addresses**, not verified subnet boundaries or proof that the
entire prefix is routed. Multiple independent networks can share a tree or a hop estimate; NAT, asymmetric routing,
missing traffic, proxy ARP, and unusual initial TTLs can all affect the result. The first pass retains aggregated
source/destination/TTL observations in memory until capture ends, so memory use grows with traffic diversity.

NAT detection is about finding NAT hosts. The subnet hierarchy reports them per address in `possible_nat_gateways`:
a source address seen at more than one estimated depth, or with more than one assumed initial TTL. A gateway sending its own traffic while
translating hosts behind it produces both. Such an address counts only at its shallowest depth when the hierarchy
tests for TTL steps, so translated traffic cannot fake a deeper network inside the gateway's subnet; the lead is
reported on the subnet or host that contains it. A single address seen only at one deeper depth is not flagged,
because a routed `/32` produces the same observations. Leads are unconfirmed; their absence does not prove NAT is
absent.
