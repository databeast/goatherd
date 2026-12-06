// Package synthetic builds deterministic Ethernet captures with documented ground truth.
package synthetic

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type Link struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type Source struct {
	Host            string   `json:"host"`
	Subnet          string   `json:"configured_subnet"`
	OriginalAddress string   `json:"original_address"`
	ObservedAddress string   `json:"observed_address"`
	Path            []string `json:"path_to_upstream"`
	InitialTTL      uint8    `json:"initial_ttl"`
	ObservedTTL     uint8    `json:"observed_ttl"`
	Packets         int      `json:"packets"`
	Translated      bool     `json:"source_translated"`
	PreviousMAC     string   `json:"previous_mac,omitempty"`
	Activity        string   `json:"activity,omitempty"`
}

type Route struct {
	Router string `json:"router"`
	Prefix string `json:"routed_prefix"`
}

type Truth struct {
	Scenario     string   `json:"scenario"`
	Description  string   `json:"description"`
	CaptureLink  Link     `json:"capture_link"`
	UpstreamMAC  string   `json:"upstream_mac"`
	PreviousMAC  string   `json:"previous_mac"`
	Links        []Link   `json:"links"`
	Sources      []Source `json:"sources"`
	HasNAT       bool     `json:"has_source_nat"`
	Routes       []Route  `json:"routes,omitempty"`
	CaptureLinks []Link   `json:"capture_links,omitempty"`
	Seed         *int64   `json:"seed,omitempty"`
	// Inbound traffic crosses the capture link from upstream to the
	// previous hop; it is not a source behind the previous hop.
	Inbound     []Inbound `json:"inbound,omitempty"`
	PreviousARP string    `json:"previous_hop_arp_address,omitempty"`
	// Server, when set, places the capture on a server: UpstreamMAC is the
	// server's MAC and PreviousMAC its gateway. Sources open connections to
	// the server's address and the server replies; no ARP is captured.
	Server *ServerCapture `json:"server_capture,omitempty"`
}

// ServerCapture describes a capture taken on the server itself.
type ServerCapture struct {
	Address string `json:"server_address"`
	// LocalClients share the server's segment and reach it directly.
	LocalClients []LocalClient `json:"local_clients,omitempty"`
}

// LocalClient is a host on the server's own segment.
type LocalClient struct {
	MAC     string `json:"mac"`
	Address string `json:"address"`
	Packets int    `json:"packets"`
}

// Inbound is internet-originated traffic toward an internal host: return
// traffic for outbound connections, or connection openings to a server.
type Inbound struct {
	Source      string `json:"source_address"`
	Destination string `json:"destination_address"`
	ObservedTTL uint8  `json:"observed_ttl"`
	Packets     int    `json:"packets"`
	SYN         bool   `json:"connection_opening"`
}

// Scenarios includes a NAT case and a routed /32 case with identical observed packets.
func Scenarios() []string {
	return []string{"routed-subnets", "translated", "routed-host", "nat-gateway", "return-traffic", "hierarchy", "hierarchy-traffic", "hierarchy-traffic-dense", "hierarchy-traffic-full", "server"}
}

func Dataset(scenario string) (Truth, error) {
	if scenario == "nat-gateway" {
		return natGateway(), nil
	}
	if scenario == "return-traffic" {
		return returnTraffic(), nil
	}
	if scenario == "server" {
		return serverCapture(), nil
	}
	if scenario == "hierarchy" {
		return hierarchy(), nil
	}
	if scenario == "hierarchy-traffic" {
		return hierarchyTraffic(), nil
	}
	if scenario == "hierarchy-traffic-dense" {
		return hierarchyTrafficDense(), nil
	}
	if scenario == "hierarchy-traffic-full" {
		return hierarchyTrafficFull(), nil
	}
	if scenario != "translated" && scenario != "routed-host" && scenario != "routed-subnets" {
		return Truth{}, fmt.Errorf("unknown synthetic scenario %q", scenario)
	}
	t := Truth{
		Scenario: scenario, CaptureLink: Link{"edge", "core"},
		UpstreamMAC: "02:00:00:00:00:01", PreviousMAC: "02:00:00:00:00:02",
		Links: []Link{
			{"host-a1", "edge"}, {"host-a2", "edge"}, {"host-b1", "distribution"},
			{"host-b2", "distribution"}, {"distribution", "edge"},
			{"host-c1", "access"}, {"host-c2", "access"}, {"access", "distribution"},
			{"edge", "core"},
		},
	}
	add := func(host, subnet, original, observed string, path []string, packets int, translated bool) {
		// Each router before the capture link decrements the host's initial TTL.
		t.Sources = append(t.Sources, Source{Host: host, Subnet: subnet, OriginalAddress: original,
			ObservedAddress: observed, Path: path, InitialTTL: 64, ObservedTTL: 64 - uint8(len(path)-2),
			Packets: packets, Translated: translated})
	}
	add("host-a1", "10.1.0.0/24", "10.1.0.10", "10.1.0.10", []string{"host-a1", "edge", "core"}, 20, false)
	add("host-a2", "10.1.0.0/24", "10.1.0.200", "10.1.0.200", []string{"host-a2", "edge", "core"}, 20, false)
	add("host-b1", "10.2.0.0/24", "10.2.0.10", "10.2.0.10", []string{"host-b1", "distribution", "edge", "core"}, 5, false)
	add("host-b2", "10.2.0.0/24", "10.2.0.200", "10.2.0.200", []string{"host-b2", "distribution", "edge", "core"}, 5, false)
	add("host-c1", "10.3.0.0/24", "10.3.0.10", "10.3.0.10", []string{"host-c1", "access", "distribution", "edge", "core"}, 4, false)
	add("host-c2", "10.3.0.0/24", "10.3.0.200", "10.3.0.200", []string{"host-c2", "access", "distribution", "edge", "core"}, 4, false)
	// Every router behind the capture link routes the space downstream of it.
	t.Routes = []Route{{"edge", "10.0.0.0/8"}, {"distribution", "10.2.0.0/15"}, {"access", "10.3.0.0/24"}}
	if scenario == "routed-subnets" {
		t.Description = "Three routed subnets at different depths, without source NAT."
		return t, nil
	}
	t.Links = append(t.Links, Link{"deep-host", "branch"}, Link{"branch", "edge"})
	if scenario == "translated" {
		t.Description = "A branch router translates a private host to 10.1.0.42 before the observed link."
		t.HasNAT = true
		add("deep-host", "192.168.10.0/24", "192.168.10.10", "10.1.0.42", []string{"deep-host", "branch", "edge", "core"}, 3, true)
		t.Routes = append(t.Routes, Route{"branch", "192.168.10.0/24"})
	} else {
		t.Routes = append(t.Routes, Route{"branch", "10.1.0.42/32"})
		t.Description = "A routed host has a more-specific /32 route; no address translation occurs."
		add("deep-host", "10.1.0.42/32", "10.1.0.42", "10.1.0.42", []string{"deep-host", "branch", "edge", "core"}, 3, false)
	}
	return t, nil
}

// WritePCAP writes only packets crossing the specified fabric toward core.
func WritePCAP(w io.Writer, truth Truth) error {
	upstream, err := net.ParseMAC(truth.UpstreamMAC)
	if err != nil {
		return err
	}
	previous, err := net.ParseMAC(truth.PreviousMAC)
	if err != nil {
		return err
	}
	buffered := bufio.NewWriterSize(w, 256*1024)
	writer := pcapgo.NewWriter(buffered)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return err
	}
	index := 0
	write := func(serializable ...gopacket.SerializableLayer) error {
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, serializable...); err != nil {
			return err
		}
		packet := buffer.Bytes()
		err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, int64(index)*1000000), CaptureLength: len(packet), Length: len(packet)}, packet)
		index++
		return err
	}
	if truth.Server == nil {
		if err := write(&layers.Ethernet{SrcMAC: upstream, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPReply,
				SourceHwAddress: upstream, SourceProtAddress: net.IPv4(203, 0, 113, 1).To4(), DstHwAddress: previous, DstProtAddress: net.IPv4(203, 0, 113, 2).To4()}); err != nil {
			return err
		}
	}
	if truth.PreviousARP != "" {
		if err := write(&layers.Ethernet{SrcMAC: previous, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeARP},
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPReply,
				SourceHwAddress: previous, SourceProtAddress: net.ParseIP(truth.PreviousARP).To4(), DstHwAddress: upstream, DstProtAddress: net.IPv4(203, 0, 113, 1).To4()}); err != nil {
			return err
		}
	}
	writeTCP := func(srcMAC, dstMAC net.HardwareAddr, src, dst string, ttl uint8, syn bool) error {
		ip := &layers.IPv4{Version: 4, TTL: ttl, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(10000 + index%50000), DstPort: 443, Seq: uint32(index), SYN: syn, ACK: !syn, Window: 65535}
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			return err
		}
		return write(&layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}, ip, tcp)
	}
	destination := "198.51.100.1"
	if truth.Server != nil {
		destination = truth.Server.Address
	}
	order := make([]int, 0)
	for i, source := range truth.Sources {
		for n := 0; n < source.Packets; n++ {
			order = append(order, i)
		}
	}
	if truth.Seed != nil {
		random := rand.New(rand.NewSource(*truth.Seed))
		random.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	}
	for _, sourceIndex := range order {
		source := truth.Sources[sourceIndex]
		sourceMAC := previous
		if source.PreviousMAC != "" {
			sourceMAC, err = net.ParseMAC(source.PreviousMAC)
			if err != nil {
				return fmt.Errorf("invalid previous MAC for %s: %w", source.Host, err)
			}
		}
		// Each outbound packet opens a client connection.
		if err := writeTCP(sourceMAC, upstream, source.ObservedAddress, destination, source.ObservedTTL, true); err != nil {
			return err
		}
		if truth.Server != nil {
			// The server answers from its own address at its initial TTL.
			if err := writeTCP(upstream, sourceMAC, destination, source.ObservedAddress, 64, false); err != nil {
				return err
			}
		}
	}
	if truth.Server != nil {
		for _, client := range truth.Server.LocalClients {
			mac, err := net.ParseMAC(client.MAC)
			if err != nil {
				return fmt.Errorf("invalid local client MAC %s: %w", client.MAC, err)
			}
			for n := 0; n < client.Packets; n++ {
				if err := writeTCP(mac, upstream, client.Address, destination, 64, true); err != nil {
					return err
				}
				if err := writeTCP(upstream, mac, destination, client.Address, 64, false); err != nil {
					return err
				}
			}
		}
	}
	for _, flow := range truth.Inbound {
		for n := 0; n < flow.Packets; n++ {
			if err := writeTCP(upstream, previous, flow.Source, flow.Destination, flow.ObservedTTL, flow.SYN); err != nil {
				return err
			}
		}
	}
	return buffered.Flush()
}
