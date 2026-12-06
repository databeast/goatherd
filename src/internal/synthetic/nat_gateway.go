package synthetic

import "fmt"

// natGateway places a source-NAT gateway inside a routed subnet. The gateway
// sends its own traffic, and hosts behind it are translated to its address,
// so one observed address carries two estimated depths and two initial TTLs.
func natGateway() Truth {
	t := Truth{
		Scenario:    "nat-gateway",
		Description: "A NAT gateway at 10.10.0.77 inside 10.10.0.0/24 translates hosts with mixed initial TTLs; a routed 10.20.0.0/24 sits one hop deeper.",
		CaptureLink: Link{"edge", "core"},
		UpstreamMAC: "02:00:00:00:00:01", PreviousMAC: "02:00:00:00:00:02",
		HasNAT: true,
		Links:  []Link{{"edge", "core"}, {"access", "edge"}, {"nat-gw", "edge"}},
		// Every router behind the capture link routes the space downstream of it.
		Routes: []Route{{"edge", "10.0.0.0/8"}, {"access", "10.20.0.0/24"}, {"nat-gw", "192.168.1.0/24"}},
	}
	add := func(host, subnet, original, observed string, path []string, initial uint8, packets int, translated bool) {
		t.Sources = append(t.Sources, Source{Host: host, Subnet: subnet, OriginalAddress: original, ObservedAddress: observed,
			Path: path, InitialTTL: initial, ObservedTTL: initial - uint8(len(path)-2), Packets: packets, Translated: translated})
	}
	for i, last := range []int{5, 20, 60, 130, 180, 240} {
		host := fmt.Sprintf("lan-%d", i)
		t.Links = append(t.Links, Link{host, "edge"})
		add(host, "10.10.0.0/24", fmt.Sprintf("10.10.0.%d", last), fmt.Sprintf("10.10.0.%d", last), []string{host, "edge", "core"}, 64, 3, false)
	}
	add("nat-gw", "10.10.0.0/24", "10.10.0.77", "10.10.0.77", []string{"nat-gw", "edge", "core"}, 64, 2, false)
	for i, initial := range []uint8{64, 128, 64, 128} {
		host := fmt.Sprintf("private-%d", i)
		t.Links = append(t.Links, Link{host, "nat-gw"})
		add(host, "192.168.1.0/24", fmt.Sprintf("192.168.1.%d", 10+i), "10.10.0.77", []string{host, "nat-gw", "edge", "core"}, initial, 4, true)
	}
	for i, last := range []int{9, 99, 199} {
		host := fmt.Sprintf("routed-%d", i)
		t.Links = append(t.Links, Link{host, "access"})
		add(host, "10.20.0.0/24", fmt.Sprintf("10.20.0.%d", last), fmt.Sprintf("10.20.0.%d", last), []string{host, "access", "edge", "core"}, 64, 3, false)
	}
	return t
}
