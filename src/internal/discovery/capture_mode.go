package discovery

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// CaptureMode says where the capture was taken. In span mode the capture
// sees a link carrying many hosts' traffic toward an upstream gateway. In
// server mode the capture host only sees clients connecting to itself.
type CaptureMode string

const (
	// CaptureAuto detects the mode from the capture's own evidence.
	CaptureAuto   CaptureMode = ""
	CaptureSpan   CaptureMode = "span"
	CaptureServer CaptureMode = "server"
)

// ModeSelection says whether the capture mode was configured or detected.
type ModeSelection string

const (
	ModeConfigured ModeSelection = "configured"
	ModeDetected   ModeSelection = "detected"
)

// ReportOptions configures report generation. The zero value detects the
// capture mode and the selected MAC.
type ReportOptions struct {
	// Selected is the upstream MAC in span mode, the capture host's MAC in
	// server mode.
	Selected net.HardwareAddr
	Mode     CaptureMode
	// LocalSubnets are the capture host's own segments in server mode.
	// Their sources are local clients and are not analyzed.
	LocalSubnets []netip.Prefix
}

// Server-capture detection thresholds.
const (
	// serverMaxAddresses is how many destination addresses a server's
	// inbound SYNs may collapse onto.
	serverMaxAddresses = 4
	serverMinClients   = 3
	serverSYNShare     = 0.95
	serverFrameShare   = 0.9
	// serverOriginatedShare is the share of the receiver's own frames that
	// must leave from its SYN destination addresses at zero prior hops.
	serverOriginatedShare = 0.9
)

// ServerEvidence is the capture's evidence for having been taken on a server.
// Every signal is derived from captured frames, so it is available from pcap.
type ServerEvidence struct {
	ReceiverMAC  string   `json:"syn_receiver_mac,omitempty"`
	SYNPackets   uint64   `json:"syn_packets"`
	SYNSources   int      `json:"distinct_syn_sources"`
	Addresses    []string `json:"syn_destination_addresses"`
	AddressShare float64  `json:"syn_destination_share"`
	// Concentrated: SYNs from several sources collapse onto a few
	// destination addresses, the receiver's own.
	Concentrated bool    `json:"syns_concentrated"`
	FrameShare   float64 `json:"unicast_frame_share"`
	// OnEveryFrame: the receiver sends or receives nearly every frame.
	OnEveryFrame bool    `json:"on_nearly_every_frame"`
	SentPackets  uint64  `json:"sent_packets"`
	Originated   float64 `json:"originated_share"`
	// Originates: the receiver's own frames leave from its SYN destination
	// addresses at zero prior hops. A gateway's frames are forwarded and
	// arrive with prior hops; a server's are its own.
	Originates bool `json:"originates_own_frames"`
	addresses  map[uint32]bool
}

// CaptureModeReport records the capture mode used and why.
type CaptureModeReport struct {
	Mode      CaptureMode    `json:"mode"`
	Selection ModeSelection  `json:"selection"`
	Evidence  ServerEvidence `json:"server_evidence"`
	// GatewayMAC delivers remote clients to the capture host in server mode.
	GatewayMAC         string   `json:"gateway_mac,omitempty"`
	LocalSubnets       []string `json:"local_subnets,omitempty"`
	LocalClientPackets uint64   `json:"skipped_local_client_packets,omitempty"`
	Note               string   `json:"note,omitempty"`
}

// serverEvidence measures the server-capture signals for the MAC receiving
// the most TCP SYNs, counting SYNs to its own addresses.
func (a *Analyzer) serverEvidence() ServerEvidence {
	syns := make(map[string]uint64)
	frames := make(map[string]uint64)
	var total uint64
	for obs, count := range a.observations {
		total += count
		frames[obs.mac] += count
		if obs.srcMAC != "" && obs.srcMAC != obs.mac {
			frames[obs.srcMAC] += count
		}
		if obs.syn {
			syns[obs.mac] += count
		}
	}
	// SYN volume picks the receiver; presence on more frames breaks ties.
	receiver := ""
	for mac, count := range syns {
		best := syns[receiver]
		if receiver == "" || count > best || count == best && (frames[mac] > frames[receiver] ||
			frames[mac] == frames[receiver] && mac < receiver) {
			receiver = mac
		}
	}
	evidence := ServerEvidence{Addresses: []string{}, addresses: map[uint32]bool{}}
	if receiver == "" {
		return evidence
	}
	evidence.ReceiverMAC, evidence.SYNPackets = receiver, syns[receiver]
	destinations := make(map[uint32]uint64)
	sources := make(map[uint32]bool)
	for obs, count := range a.observations {
		if obs.syn && obs.mac == receiver {
			destinations[obs.dest] += count
			sources[obs.source] = true
		}
	}
	evidence.SYNSources = len(sources)
	ranked := make([]uint32, 0, len(destinations))
	for addr := range destinations {
		ranked = append(ranked, addr)
	}
	sort.Slice(ranked, func(i, j int) bool {
		if destinations[ranked[i]] != destinations[ranked[j]] {
			return destinations[ranked[i]] > destinations[ranked[j]]
		}
		return ranked[i] < ranked[j]
	})
	if len(ranked) > serverMaxAddresses {
		ranked = ranked[:serverMaxAddresses]
	}
	var covered uint64
	for _, addr := range ranked {
		covered += destinations[addr]
		evidence.addresses[addr] = true
	}
	sort.Slice(ranked, func(i, j int) bool { return ranked[i] < ranked[j] })
	for _, addr := range ranked {
		evidence.Addresses = append(evidence.Addresses, ipString(addr))
	}
	evidence.AddressShare = float64(covered) / float64(evidence.SYNPackets)
	evidence.Concentrated = evidence.SYNSources >= serverMinClients && evidence.AddressShare >= serverSYNShare
	evidence.FrameShare = float64(frames[receiver]) / float64(total)
	evidence.OnEveryFrame = evidence.FrameShare >= serverFrameShare
	var originated uint64
	for obs, count := range a.observations {
		if obs.srcMAC != receiver {
			continue
		}
		evidence.SentPackets += count
		_, hops, ok := estimateTTL(obs.ttl, a.maxHops)
		if ok && hops == 0 && (evidence.addresses[obs.source] || a.arp[receiver][obs.source]) {
			originated += count
		}
	}
	if evidence.SentPackets > 0 {
		evidence.Originated = float64(originated) / float64(evidence.SentPackets)
	}
	evidence.Originates = evidence.SentPackets > 0 && evidence.Originated >= serverOriginatedShare
	return evidence
}

// detectMode chooses server mode only when the receiver's SYNs are
// concentrated on a few addresses and it originates its own frames from
// them. Concentration alone also fits a span link whose clients all reach
// one remote service; frames on every packet also fit a span gateway.
func detectMode(evidence ServerEvidence) (CaptureMode, string) {
	if evidence.Concentrated && evidence.Originates {
		return CaptureServer, ""
	}
	if evidence.Concentrated && evidence.SentPackets == 0 {
		return CaptureSpan, "inbound SYNs concentrate on " + strings.Join(evidence.Addresses, ", ") +
			" but the receiver sent no frames to confirm it is their endpoint; use --server if this capture was taken on that host"
	}
	return CaptureSpan, ""
}

// captureScope selects the observations under analysis.
type captureScope struct {
	mac     string
	server  bool
	gateway string
	local   []netip.Prefix
}

func spanScope(mac string) captureScope { return captureScope{mac: mac} }

// includes reports whether an observation is analyzed traffic. In span mode
// that is traffic forwarded through the selected upstream, not addressed to
// its own ARP addresses. In server mode it is traffic addressed to the
// capture host from remote clients.
func (a *Analyzer) includes(scope captureScope, obs observation) bool {
	if obs.mac != scope.mac || scope.mac == "" {
		return false
	}
	if !scope.server {
		return !a.arp[scope.mac][obs.dest]
	}
	return !a.localClient(scope, obs)
}

// localClient reports whether a frame to the capture host comes from its own
// segment: a source in a configured local subnet, or one delivered by a MAC
// other than the gateway without evidence of a prior hop. The host knows its
// own subnet, so these sources say nothing about the network beyond it.
func (a *Analyzer) localClient(scope captureScope, obs observation) bool {
	for _, prefix := range scope.local {
		if prefixContains(prefix, obs.source) {
			return true
		}
	}
	if obs.srcMAC == "" || obs.srcMAC == scope.gateway {
		return false
	}
	_, hops, ok := estimateTTL(obs.ttl, a.maxHops)
	return !ok || hops == 0
}

// serverGateway picks the MAC delivering the most distinct source addresses
// to the capture host: a router fronts many sources, a local client one.
func (a *Analyzer) serverGateway(host string, local []netip.Prefix) string {
	sources := make(map[string]map[uint32]bool)
	packets := make(map[string]uint64)
	for obs, count := range a.observations {
		if obs.mac != host || obs.srcMAC == "" {
			continue
		}
		inLocal := false
		for _, prefix := range local {
			if prefixContains(prefix, obs.source) {
				inLocal = true
			}
		}
		if inLocal {
			continue
		}
		if sources[obs.srcMAC] == nil {
			sources[obs.srcMAC] = make(map[uint32]bool)
		}
		sources[obs.srcMAC][obs.source] = true
		packets[obs.srcMAC] += count
	}
	gateway := ""
	for mac, set := range sources {
		if gateway == "" || len(set) > len(sources[gateway]) ||
			len(set) == len(sources[gateway]) && (packets[mac] > packets[gateway] ||
				packets[mac] == packets[gateway] && mac < gateway) {
			gateway = mac
		}
	}
	return gateway
}
