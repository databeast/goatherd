package collector

import (
	"encoding/json"
	"fmt"
	"net"

	"github.com/databeast/goatherd/internal/coordination"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/quality"
)

// maxPendingObservations bounds one batch: distinct observation keys and ARP
// associations held before a flush. The coordinator aggregates identical
// observations anyway, so counting them here loses nothing.
const maxPendingObservations = 1024

type remoteKey struct {
	srcMAC, dstMAC string
	srcIP, dstIP   [4]byte
	ttl            uint8
	syn            bool
}

type arpKey struct {
	mac string
	ip  [4]byte
}

// RemoteSink forwards capture observations to a coordinator stream in
// aggregated batches, so the capture loop sends once per batch, not per packet.
type RemoteSink struct {
	stream  coordination.Coordinator_CollectClient
	err     error
	pending map[remoteKey]uint64
	order   []remoteKey
	arp     map[arpKey]bool
	arpList []arpKey
}

// NewRemoteSink registers the capture point with a known upstream MAC, or
// none, leaving the capture mode to detection.
func NewRemoteSink(stream coordination.Coordinator_CollectClient, name string, maxHops uint8, upstream net.HardwareAddr) (*RemoteSink, error) {
	return NewRemoteSinkWith(stream, name, maxHops, discovery.ReportOptions{Selected: upstream})
}

// NewRemoteSinkWith registers the capture point with its report options:
// the selected MAC, capture mode and local subnets.
func NewRemoteSinkWith(stream coordination.Coordinator_CollectClient, name string, maxHops uint8, options discovery.ReportOptions) (*RemoteSink, error) {
	s := &RemoteSink{stream: stream, pending: make(map[remoteKey]uint64), arp: make(map[arpKey]bool)}
	registration := &coordination.Registration{CapturePoint: name, MaxHops: uint32(maxHops),
		UpstreamMac: options.Selected, CaptureMode: string(options.Mode)}
	for _, prefix := range options.LocalSubnets {
		registration.LocalSubnets = append(registration.LocalSubnets, prefix.String())
	}
	err := stream.Send(&coordination.Observation{Data: &coordination.Observation_Registration{Registration: registration}})
	if err != nil {
		return nil, fmt.Errorf("register capture point: %w", err)
	}
	return s, nil
}

func to4(ip net.IP) ([4]byte, bool) {
	var out [4]byte
	v4 := ip.To4()
	if v4 == nil {
		return out, false
	}
	copy(out[:], v4)
	return out, true
}

func (s *RemoteSink) ObserveARP(mac net.HardwareAddr, ip net.IP) {
	addr, ok := to4(ip)
	if s.err != nil || !ok {
		return
	}
	key := arpKey{mac: string(mac), ip: addr}
	if !s.arp[key] {
		s.arp[key] = true
		s.arpList = append(s.arpList, key)
	}
	s.flushIfFull()
}

func (s *RemoteSink) ObserveIPv4(mac net.HardwareAddr, src, dst net.IP, ttl uint8) {
	s.ObserveIPv4Packet(discovery.IPv4Observation{DstMAC: mac, SrcIP: src, DstIP: dst, TTL: ttl})
}

func (s *RemoteSink) ObserveIPv4Ethernet(srcMAC, mac net.HardwareAddr, src, dst net.IP, ttl uint8) {
	s.ObserveIPv4Packet(discovery.IPv4Observation{SrcMAC: srcMAC, DstMAC: mac, SrcIP: src, DstIP: dst, TTL: ttl})
}

func (s *RemoteSink) ObserveIPv4Packet(o discovery.IPv4Observation) {
	srcIP, srcOK := to4(o.SrcIP)
	dstIP, dstOK := to4(o.DstIP)
	if s.err != nil || !srcOK || !dstOK {
		return
	}
	key := remoteKey{srcMAC: string(o.SrcMAC), dstMAC: string(o.DstMAC), srcIP: srcIP, dstIP: dstIP, ttl: o.TTL, syn: o.SYN}
	if s.pending[key] == 0 {
		s.order = append(s.order, key)
	}
	s.pending[key]++
	s.flushIfFull()
}

func (s *RemoteSink) flushIfFull() {
	if len(s.order)+len(s.arpList) >= maxPendingObservations {
		s.flush()
	}
}

// flush sends pending observations as one batch, in first-seen order.
func (s *RemoteSink) flush() {
	if s.err != nil || len(s.order)+len(s.arpList) == 0 {
		return
	}
	batch := &coordination.Batch{}
	for _, key := range s.arpList {
		ip := key.ip
		batch.Arp = append(batch.Arp, &coordination.ARP{Mac: []byte(key.mac), Ip: ip[:]})
	}
	for _, key := range s.order {
		src, dst := key.srcIP, key.dstIP
		batch.Ipv4 = append(batch.Ipv4, &coordination.IPv4{SourceMac: []byte(key.srcMAC), DestinationMac: []byte(key.dstMAC),
			SourceIp: src[:], DestinationIp: dst[:], Ttl: uint32(key.ttl), TcpSyn: key.syn, Count: s.pending[key]})
	}
	s.pending, s.order = make(map[remoteKey]uint64), nil
	s.arp, s.arpList = make(map[arpKey]bool), nil
	s.err = s.stream.Send(&coordination.Observation{Data: &coordination.Observation_Batch{Batch: batch}})
}

// Flush sends pending observations now. Observe flushes with each quality
// update (about every five seconds) and when a batch fills.
func (s *RemoteSink) Flush() error {
	s.flush()
	return s.err
}

func (s *RemoteSink) Err() error { return s.err }

// ObserveQuality flushes pending observations first, so a quality snapshot
// never reports packets the coordinator has not yet received.
func (s *RemoteSink) ObserveQuality(snapshot quality.Snapshot) {
	s.flush()
	if s.err != nil {
		return
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		s.err = fmt.Errorf("encode capture quality: %w", err)
		return
	}
	s.err = s.stream.Send(&coordination.Observation{Data: &coordination.Observation_QualityJson{QualityJson: data}})
}

func (s *RemoteSink) Close() (*coordination.CollectResult, error) {
	s.flush()
	result, err := s.stream.CloseAndRecv()
	if err != nil {
		return nil, fmt.Errorf("complete observation stream: %w", err)
	}
	if s.err != nil {
		return nil, fmt.Errorf("send observation: %w", s.err)
	}
	return result, nil
}
