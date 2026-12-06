package synthetic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// serverCapture captures on a server whose only visibility is its own
// clients. The jagged hierarchy's clients reach it through one gateway, a
// few local clients share its segment, and it answers every connection.
// Every client path ends gateway, server: the gateway is one more prior hop
// than on the hierarchy fixture's span link, so the deepest clients are
// seven hops away.
func serverCapture() Truth {
	const gateway, server = "server-gw", "server"
	t := Truth{
		Scenario:    "server",
		Description: "Captured on a server at 192.0.2.10: the jagged 40-subnet hierarchy connects through one gateway, three local clients connect directly, and the server replies; no ARP.",
		CaptureLink: Link{From: gateway, To: server},
		UpstreamMAC: "02:00:00:00:00:10",
		PreviousMAC: "02:00:00:00:00:01",
		Links:       []Link{{gateway, server}},
		Server: &ServerCapture{Address: "192.0.2.10", LocalClients: []LocalClient{
			{MAC: "02:00:00:00:01:20", Address: "192.0.2.20", Packets: 4},
			{MAC: "02:00:00:00:01:30", Address: "192.0.2.30", Packets: 4},
			{MAC: "02:00:00:00:01:40", Address: "192.0.2.40", Packets: 4},
		}},
	}
	var place func(r router, ancestors []string)
	place = func(r router, ancestors []string) {
		routers := append([]string{r.name}, ancestors...)
		t.Routes = append(t.Routes, Route{r.name, r.prefix})
		for _, subnet := range r.subnets {
			prefix := netip.MustParsePrefix(subnet)
			raw := prefix.Addr().As4()
			start := binary.BigEndian.Uint32(raw[:])
			size := uint32(1) << uint(32-prefix.Bits())
			for i, offset := range []uint32{1, size - 2} {
				binary.BigEndian.PutUint32(raw[:], start+offset)
				address := netip.AddrFrom4(raw).String()
				host := fmt.Sprintf("host-%s-%d", subnet, i)
				path := append(append([]string{host}, routers...), gateway, server)
				t.Links = append(t.Links, Link{host, r.name})
				t.Sources = append(t.Sources, Source{
					Host: host, Subnet: subnet, OriginalAddress: address, ObservedAddress: address,
					Path: path, InitialTTL: 64, ObservedTTL: 64 - uint8(len(path)-2),
					Packets: 3 + (len(t.Sources))%3, PreviousMAC: t.PreviousMAC,
				})
			}
		}
		for _, child := range r.children {
			t.Links = append(t.Links, Link{child.name, r.name})
			place(child, routers)
		}
	}
	for _, top := range hierarchyTopology() {
		t.Links = append(t.Links, Link{top.name, gateway})
		place(top, nil)
	}
	return t
}
