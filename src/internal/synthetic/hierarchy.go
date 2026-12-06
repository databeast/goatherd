package synthetic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// router is one routed prefix in the hierarchy: the subnets attached to it
// and the routers below it.
type router struct {
	name     string
	prefix   string
	subnets  []string
	children []router
}

// hierarchyTopology is a jagged two-branch network of 40 subnets. Fan-out
// and depth grow less regular further down: stub regions, distribution
// routers with no access layer, and one branch reaching six prior hops.
func hierarchyTopology() []router {
	return []router{
		{name: "top-0", prefix: "10.0.0.0/8", subnets: []string{"10.0.0.0/16"}, children: []router{
			{name: "region-0-a", prefix: "10.16.0.0/12", subnets: []string{"10.16.0.0/16"}, children: []router{
				{name: "dist-0-a1", prefix: "10.17.0.0/16", subnets: []string{"10.17.0.0/20", "10.17.16.0/22"}, children: []router{
					{name: "access-0-a1x", prefix: "10.17.64.0/18", subnets: []string{"10.17.64.0/24", "10.17.65.0/25", "10.17.66.0/26", "10.17.67.0/24"}},
					{name: "access-0-a1y", prefix: "10.17.128.0/20", subnets: []string{"10.17.128.0/24"}, children: []router{
						{name: "leaf-0-a1y1", prefix: "10.17.136.0/22", subnets: []string{"10.17.136.0/26", "10.17.136.64/26"}},
					}},
				}},
				{name: "dist-0-a2", prefix: "10.18.0.0/16", subnets: []string{"10.18.0.0/24"}},
			}},
			{name: "region-0-b", prefix: "10.32.0.0/12", subnets: []string{"10.32.0.0/20"}, children: []router{
				{name: "dist-0-b1", prefix: "10.33.0.0/16", subnets: []string{"10.33.0.0/24", "10.33.1.0/24"}},
				{name: "dist-0-b2", prefix: "10.34.0.0/16", subnets: []string{"10.34.0.0/22"}, children: []router{
					{name: "access-0-b2x", prefix: "10.34.32.0/19", subnets: []string{"10.34.32.0/24", "10.34.33.0/24"}},
				}},
				{name: "dist-0-b3", prefix: "10.35.0.0/16", subnets: []string{"10.35.0.0/24"}, children: []router{
					{name: "access-0-b3x", prefix: "10.35.64.0/18", subnets: []string{"10.35.64.0/24", "10.35.65.0/24", "10.35.66.0/24"}},
				}},
			}},
			{name: "region-0-c", prefix: "10.48.0.0/12", subnets: []string{"10.48.0.0/16"}},
		}},
		{name: "top-1", prefix: "11.0.0.0/8", subnets: []string{"11.0.0.0/24"}, children: []router{
			{name: "region-1-a", prefix: "11.16.0.0/12", subnets: []string{"11.16.0.0/20"}, children: []router{
				{name: "dist-1-a1", prefix: "11.17.0.0/16", children: []router{
					{name: "access-1-a1x", prefix: "11.17.0.0/18", subnets: []string{"11.17.0.0/24", "11.17.1.0/26", "11.17.1.64/26"}, children: []router{
						{name: "leaf-1-a1x1", prefix: "11.17.32.0/20", subnets: []string{"11.17.32.0/24", "11.17.33.0/25"}, children: []router{
							{name: "stub-1-a1x1a", prefix: "11.17.40.0/22", subnets: []string{"11.17.40.0/26"}},
						}},
					}},
				}},
				{name: "dist-1-a2", prefix: "11.18.0.0/16", subnets: []string{"11.18.0.0/22", "11.18.4.0/24"}},
			}},
			{name: "region-1-b", prefix: "11.32.0.0/12", subnets: []string{"11.32.0.0/16"}, children: []router{
				{name: "dist-1-b1", prefix: "11.33.0.0/16", subnets: []string{"11.33.0.0/24"}, children: []router{
					{name: "access-1-b1x", prefix: "11.33.128.0/17", subnets: []string{"11.33.128.0/24", "11.33.129.0/24", "11.33.130.0/25"}},
				}},
				{name: "dist-1-b2", prefix: "11.34.0.0/16", subnets: []string{"11.34.0.0/24", "11.34.8.0/21"}},
			}},
		}},
	}
}

// hierarchy places the two top routers on one observed Ethernet fabric. All
// traffic crosses the fabric toward core; there is one frame per packet.
// Each subnet has two sources spanning it, at its first and last usable
// addresses, so its observed range is its configured range.
func hierarchy() Truth {
	t := Truth{
		Scenario:    "hierarchy",
		Description: "Two /8 branches with jagged fan-out and depth: 40 subnets from /16 to /26, one to six prior hops; no NAT.",
		CaptureLink: Link{From: "shared-fabric", To: "core"},
		UpstreamMAC: "02:00:00:00:00:01",
		PreviousMAC: "02:00:00:00:00:02",
	}
	var place func(r router, ancestors []string, mac string)
	place = func(r router, ancestors []string, mac string) {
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
				path := append(append([]string{host}, routers...), "core")
				t.Links = append(t.Links, Link{host, r.name})
				t.Sources = append(t.Sources, Source{
					Host: host, Subnet: subnet, OriginalAddress: address, ObservedAddress: address,
					Path: path, InitialTTL: 64, ObservedTTL: 64 - uint8(len(path)-2),
					Packets: 3 + (len(t.Sources))%3, PreviousMAC: mac,
				})
			}
		}
		for _, child := range r.children {
			t.Links = append(t.Links, Link{child.name, r.name})
			place(child, routers, mac)
		}
	}
	for i, top := range hierarchyTopology() {
		mac := fmt.Sprintf("02:00:00:00:00:%02x", i+2)
		t.Links = append(t.Links, Link{top.name, "core"})
		t.CaptureLinks = append(t.CaptureLinks, Link{top.name, "core"})
		place(top, nil, mac)
	}
	return t
}
