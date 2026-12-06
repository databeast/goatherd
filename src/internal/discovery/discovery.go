// Package discovery collects passive evidence for downstream IPv4 prefixes.
package discovery

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"

	"github.com/databeast/goatherd/internal/quality"
	"github.com/databeast/goatherd/internal/subnets"
)

type observation struct {
	mac    string
	source uint32
	dest   uint32
	ttl    uint8
	srcMAC string
	syn    bool
}

// IPv4Observation is one Ethernet IPv4 frame. SYN marks a TCP connection
// opening (SYN without ACK); outbound SYN volume identifies the upstream.
type IPv4Observation struct {
	SrcMAC, DstMAC net.HardwareAddr
	SrcIP, DstIP   net.IP
	TTL            uint8
	SYN            bool
}

// Analyzer retains aggregated observations so late ARP evidence can change
// the selected gateway without losing earlier packets.
type Analyzer struct {
	arp          map[string]map[uint32]bool
	observations map[observation]uint64
	maxHops      uint8
}

func New(maxHops uint8) *Analyzer {
	return &Analyzer{
		arp:          make(map[string]map[uint32]bool),
		observations: make(map[observation]uint64),
		maxHops:      maxHops,
	}
}

// Snapshot copies the retained evidence so a report can be computed while
// observations keep arriving. The copy is proportional to the number of
// distinct observations, far cheaper than building a report.
func (a *Analyzer) Snapshot() *Analyzer {
	snapshot := &Analyzer{
		arp:          make(map[string]map[uint32]bool, len(a.arp)),
		observations: make(map[observation]uint64, len(a.observations)),
		maxHops:      a.maxHops,
	}
	for mac, ips := range a.arp {
		copied := make(map[uint32]bool, len(ips))
		for ip := range ips {
			copied[ip] = true
		}
		snapshot.arp[mac] = copied
	}
	for obs, count := range a.observations {
		snapshot.observations[obs] = count
	}
	return snapshot
}

// ObserveIPv4Count records count identical frames at once, as sent by a
// batching collector.
func (a *Analyzer) ObserveIPv4Count(o IPv4Observation, count uint64) {
	src, srcOK := ipv4(o.SrcIP)
	dst, dstOK := ipv4(o.DstIP)
	if count == 0 || !unicastMAC(o.DstMAC) || !srcOK || !dstOK {
		return
	}
	previous := ""
	if unicastMAC(o.SrcMAC) {
		previous = o.SrcMAC.String()
	}
	a.observations[observation{mac: o.DstMAC.String(), source: src, dest: dst, ttl: o.TTL, srcMAC: previous, syn: o.SYN}] += count
}

func unicastMAC(mac net.HardwareAddr) bool {
	return len(mac) == 6 && mac[0]&1 == 0 && mac.String() != "00:00:00:00:00:00"
}

func ipv4(ip net.IP) (uint32, bool) {
	addr := ip.To4()
	if addr == nil || addr.IsUnspecified() || addr.IsMulticast() || addr.Equal(net.IPv4bcast) {
		return 0, false
	}
	return binary.BigEndian.Uint32(addr), true
}

// ObserveARP records the sender's advertised IPv4-to-MAC association.
func (a *Analyzer) ObserveARP(mac net.HardwareAddr, ip net.IP) {
	addr, ok := ipv4(ip)
	if !ok || !unicastMAC(mac) {
		return
	}
	key := mac.String()
	if a.arp[key] == nil {
		a.arp[key] = make(map[uint32]bool)
	}
	a.arp[key][addr] = true
}

// ObserveIPv4 records traffic addressed to a unicast Ethernet destination.
func (a *Analyzer) ObserveIPv4(dstMAC net.HardwareAddr, srcIP, dstIP net.IP, ttl uint8) {
	a.ObserveIPv4Ethernet(nil, dstMAC, srcIP, dstIP, ttl)
}

// ObserveIPv4Ethernet also records the previous Ethernet hop when available.
func (a *Analyzer) ObserveIPv4Ethernet(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, ttl uint8) {
	a.ObserveIPv4Packet(IPv4Observation{SrcMAC: srcMAC, DstMAC: dstMAC, SrcIP: srcIP, DstIP: dstIP, TTL: ttl})
}

// ObserveIPv4Packet records a frame, including whether it opens a TCP connection.
func (a *Analyzer) ObserveIPv4Packet(o IPv4Observation) {
	a.ObserveIPv4Count(o, 1)
}

type TTLCount struct {
	Observed uint8  `json:"observed_ttl"`
	Initial  *uint8 `json:"assumed_initial_ttl"`
	Hops     *uint8 `json:"estimated_prior_hops"`
	Zero     uint64 `json:"zero"`
	One      uint64 `json:"one"`
}

type Bit struct {
	Position int        `json:"position"`
	TTL      []TTLCount `json:"ttl_counts"`
}

type Layer struct {
	Hops              *uint8     `json:"estimated_prior_hops,omitempty"`
	Prefix            string     `json:"candidate_prefix"`
	Reference         string     `json:"reference_address"`
	VarianceMask      string     `json:"variance_mask"`
	Packets           uint64     `json:"packets"`
	DistinctAddresses int        `json:"distinct_source_addresses"`
	Bits              []Bit      `json:"bits"`
	Topology          PrefixNode `json:"prefix_topology"`
}

// PrefixNode is the common-prefix tree of observed source addresses. Nodes
// are candidates, not assertions about configured routes or subnet masks.
type PrefixNode struct {
	Prefix            string       `json:"candidate_prefix"`
	Packets           uint64       `json:"packets"`
	DistinctAddresses int          `json:"distinct_source_addresses"`
	Children          []PrefixNode `json:"children,omitempty"`
}

// Report is the analysis of one capture point. In server mode UpstreamMAC
// and UpstreamIPs are the capture host's, and previous hops are the MACs
// delivering clients to it.
type Report struct {
	Capture                   *quality.Snapshot `json:"capture,omitempty"`
	CaptureMode               CaptureModeReport `json:"capture_mode"`
	UpstreamMAC               string            `json:"upstream_mac"`
	UpstreamIPs               []string          `json:"upstream_arp_ips"`
	Selection                 string            `json:"selection"`
	Candidates                []Candidate       `json:"upstream_candidates"`
	ForwardedPackets          uint64            `json:"forwarded_packets"`
	UnknownTTL                uint64            `json:"unknown_ttl_packets"`
	Overall                   Layer             `json:"overall"`
	Layers                    []Layer           `json:"hop_layers"`
	PreviousHops              []PreviousHop     `json:"previous_hops,omitempty"`
	UnknownPreviousHopPackets uint64            `json:"unknown_previous_hop_packets"`
	scope                     captureScope
}

// Candidate is a possible upstream gateway, scored by outbound TCP SYN volume
// ("browsers don't serve, servers don't browse"). ARP corroborates a
// candidate and breaks ties; it is not required.
type Candidate struct {
	MAC        string `json:"mac"`
	SYNPackets uint64 `json:"outbound_syn_packets"`
	ARP        bool   `json:"arp_advertised"`
}

func ipString(addr uint32) string {
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], addr)
	return net.IP(ip[:]).String()
}

// estimateTTL chooses the nearest common initial TTL within maxHops.
func estimateTTL(ttl, maxHops uint8) (initial, hops uint8, ok bool) {
	if ttl == 0 {
		return 0, 0, false
	}
	for _, start := range []uint8{32, 64, 128, 255} {
		if ttl <= start && start-ttl <= maxHops {
			return start, start - ttl, true
		}
	}
	return 0, 0, false
}

type ttlKey struct {
	observed, initial, hops uint8
	estimated               bool
}

type layerBuilder struct {
	reference uint32
	variance  uint32
	packets   uint64
	addresses map[uint32]uint64
	counts    [32]map[ttlKey]*TTLCount
}

func (b *layerBuilder) add(addr uint32, ttl, maxHops uint8, count uint64) {
	if b.addresses == nil {
		b.addresses = make(map[uint32]uint64)
		b.reference = addr
	}
	b.addresses[addr] += count
	b.variance |= b.reference ^ addr
	b.packets += count
	initial, hops, ok := estimateTTL(ttl, maxHops)
	key := ttlKey{ttl, initial, hops, ok}
	for i := 0; i < 32; i++ {
		if b.counts[i] == nil {
			b.counts[i] = make(map[ttlKey]*TTLCount)
		}
		entry := b.counts[i][key]
		if entry == nil {
			entry = &TTLCount{Observed: ttl}
			if ok {
				initialValue, hopValue := initial, hops
				entry.Initial, entry.Hops = &initialValue, &hopValue
			}
			b.counts[i][key] = entry
		}
		if addr&(uint32(1)<<uint(31-i)) == 0 {
			entry.Zero += count
		} else {
			entry.One += count
		}
	}
}

func (b *layerBuilder) result(hops *uint8) Layer {
	prefix := subnets.FromVariance(b.reference, b.variance)
	layer := Layer{
		Hops: hops, Prefix: prefix.String(),
		Reference: ipString(b.reference), VarianceMask: ipString(b.variance),
		Packets: b.packets, DistinctAddresses: len(b.addresses), Bits: make([]Bit, 32),
	}
	addresses := make([]uint32, 0, len(b.addresses))
	for addr := range b.addresses {
		addresses = append(addresses, addr)
	}
	sort.Slice(addresses, func(i, j int) bool { return addresses[i] < addresses[j] })
	layer.Topology = prefixTree(addresses, b.addresses)
	for i := range b.counts {
		layer.Bits[i].Position = i
		layer.Bits[i].TTL = make([]TTLCount, 0, len(b.counts[i]))
		for _, count := range b.counts[i] {
			layer.Bits[i].TTL = append(layer.Bits[i].TTL, *count)
		}
		sort.Slice(layer.Bits[i].TTL, func(x, y int) bool {
			a, c := layer.Bits[i].TTL[x], layer.Bits[i].TTL[y]
			if a.Hops == nil || c.Hops == nil {
				if a.Hops == nil && c.Hops != nil {
					return false
				}
				if a.Hops != nil && c.Hops == nil {
					return true
				}
				return a.Observed < c.Observed
			}
			if *a.Hops != *c.Hops {
				return *a.Hops < *c.Hops
			}
			if *a.Initial != *c.Initial {
				return *a.Initial < *c.Initial
			}
			return a.Observed < c.Observed
		})
	}
	return layer
}

func prefixTree(addresses []uint32, counts map[uint32]uint64) PrefixNode {
	prefix := subnets.FromVariance(addresses[0], addresses[0]^addresses[len(addresses)-1])
	node := PrefixNode{
		Prefix:            prefix.String(),
		DistinctAddresses: len(addresses),
	}
	for _, addr := range addresses {
		node.Packets += counts[addr]
	}
	if prefix.Mask != ^uint32(0) {
		bit := ^prefix.Mask - (^prefix.Mask >> 1)
		split := sort.Search(len(addresses), func(i int) bool { return addresses[i]&bit != 0 })
		node.Children = []PrefixNode{
			prefixTree(addresses[:split], counts),
			prefixTree(addresses[split:], counts),
		}
	}
	return node
}

// Report detects the capture mode and uses override, when given, as the
// selected MAC.
func (a *Analyzer) Report(override net.HardwareAddr) (Report, error) {
	return a.ReportWith(ReportOptions{Selected: override})
}

// ReportWith analyzes the evidence in the configured or detected capture
// mode. In span mode it selects the MAC receiving the most outbound TCP
// SYNs; SYNs addressed to a MAC's own ARP addresses are not forwarded
// traffic and do not count toward it. In server mode it selects the capture
// host, the receiver of inbound SYNs, and analyzes its remote clients.
func (a *Analyzer) ReportWith(options ReportOptions) (Report, error) {
	override := options.Selected
	if override != nil && !unicastMAC(override) {
		return Report{}, errors.New("upstream MAC must be a unicast Ethernet address")
	}
	evidence := a.serverEvidence()
	mode := CaptureModeReport{Mode: options.Mode, Selection: ModeConfigured, Evidence: evidence}
	if options.Mode == CaptureAuto {
		mode.Mode, mode.Note = detectMode(evidence)
		mode.Selection = ModeDetected
	}
	if mode.Mode != CaptureSpan && mode.Mode != CaptureServer {
		return Report{}, errors.New("capture mode must be span or server")
	}
	if mode.Mode == CaptureServer {
		return a.serverReport(override, options.LocalSubnets, mode)
	}
	report, err := a.spanReport(override)
	report.CaptureMode = mode
	return report, err
}

// serverReport analyzes traffic addressed to the capture host. Its own
// addresses are the destinations of its inbound SYNs and its ARP addresses.
func (a *Analyzer) serverReport(override net.HardwareAddr, local []netip.Prefix, mode CaptureModeReport) (Report, error) {
	host, selection := mode.Evidence.ReceiverMAC, "observed"
	if override != nil {
		host, selection = override.String(), "configured"
	}
	if host == "" {
		return Report{}, errors.New("no capture host: no inbound TCP SYN observed; specify --upstream-mac with the capture host's MAC")
	}
	for _, prefix := range local {
		mode.LocalSubnets = append(mode.LocalSubnets, prefix.String())
	}
	mode.GatewayMAC = a.serverGateway(host, local)
	scope := captureScope{mac: host, server: true, gateway: mode.GatewayMAC, local: local}
	addresses := make(map[uint32]bool)
	for ip := range a.arp[host] {
		addresses[ip] = true
	}
	if mode.Evidence.ReceiverMAC == host {
		for ip := range mode.Evidence.addresses {
			addresses[ip] = true
		}
	}
	report := Report{UpstreamMAC: host, Selection: selection, UpstreamIPs: []string{}, Candidates: []Candidate{}}
	for ip := range addresses {
		report.UpstreamIPs = append(report.UpstreamIPs, ipString(ip))
	}
	sort.Strings(report.UpstreamIPs)
	for obs, count := range a.observations {
		if obs.mac == host && a.localClient(scope, obs) {
			mode.LocalClientPackets += count
		}
	}
	report.CaptureMode = mode
	return a.analyze(report, scope)
}

// spanReport selects the upstream gateway on a span link.
func (a *Analyzer) spanReport(override net.HardwareAddr) (Report, error) {
	scores := make(map[string]uint64)
	for obs, count := range a.observations {
		if obs.syn && !a.arp[obs.mac][obs.dest] {
			scores[obs.mac] += count
		}
	}
	candidates := make([]Candidate, 0, len(scores))
	for candidate, count := range scores {
		candidates = append(candidates, Candidate{MAC: candidate, SYNPackets: count, ARP: len(a.arp[candidate]) > 0})
	}
	// Ranked by SYN volume; ARP-advertising MACs win ties.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].SYNPackets != candidates[j].SYNPackets {
			return candidates[i].SYNPackets > candidates[j].SYNPackets
		}
		if candidates[i].ARP != candidates[j].ARP {
			return candidates[i].ARP
		}
		return candidates[i].MAC < candidates[j].MAC
	})
	mac, selection := "", "observed"
	if override != nil {
		mac, selection = override.String(), "configured"
	} else {
		if len(candidates) == 0 {
			return Report{}, errors.New("no upstream candidate: no outbound TCP SYN observed; specify --upstream-mac")
		}
		if len(candidates) > 1 && candidates[0].SYNPackets == candidates[1].SYNPackets && candidates[0].ARP == candidates[1].ARP {
			return Report{}, errors.New("upstream candidates are tied; specify --upstream-mac")
		}
		mac = candidates[0].MAC
	}

	report := Report{UpstreamMAC: mac, Selection: selection, UpstreamIPs: []string{}, Candidates: candidates}
	for ip := range a.arp[mac] {
		report.UpstreamIPs = append(report.UpstreamIPs, ipString(ip))
	}
	sort.Strings(report.UpstreamIPs)
	return a.analyze(report, spanScope(mac))
}

// analyze builds the depth groups, previous hops and hierarchies from the
// observations in scope.
func (a *Analyzer) analyze(report Report, scope captureScope) (Report, error) {
	report.Layers = []Layer{}
	report.scope = scope
	var all layerBuilder
	weighted := make([]weightedObservation, 0)
	// Sorting makes the chosen reference address reproducible.
	observations := make([]observation, 0, len(a.observations))
	for obs := range a.observations {
		if a.includes(scope, obs) {
			observations = append(observations, obs)
		}
	}
	sort.Slice(observations, func(i, j int) bool {
		a, b := observations[i], observations[j]
		if a.source != b.source {
			return a.source < b.source
		}
		if a.dest != b.dest {
			return a.dest < b.dest
		}
		return a.ttl < b.ttl
	})
	for _, obs := range observations {
		count := a.observations[obs]
		report.ForwardedPackets += count
		all.add(obs.source, obs.ttl, a.maxHops, count)
		weighted = append(weighted, weightedObservation{obs: obs, count: count})
		_, _, ok := estimateTTL(obs.ttl, a.maxHops)
		if !ok {
			report.UnknownTTL += count
			continue
		}
	}
	if all.packets == 0 {
		if scope.server {
			return Report{}, errors.New("no IPv4 packets from remote clients observed for the capture host")
		}
		return Report{}, errors.New("no forwarded IPv4 packets observed for upstream MAC")
	}
	report.Overall = all.result(nil)
	report.PreviousHops = a.previousHops(scope)
	report.UnknownPreviousHopPackets = a.unknownPreviousHopPackets()
	report.Layers = hopLayers(weighted, a.maxHops)
	for i := range report.PreviousHops {
		hop := &report.PreviousHops[i]
		if hop.TowardUpstream != nil {
			hop.Hierarchy = BuildHierarchy(*hop.TowardUpstream, report.Overall, hop.HopLayers, a.natLeads(hop.MAC, scope))
		}
	}
	return report, nil
}
