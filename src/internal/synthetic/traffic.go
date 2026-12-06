package synthetic

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
)

// hierarchyTraffic retains the baseline topology but replaces its idealized hosts.
func hierarchyTraffic() Truth {
	t := hierarchy()
	t.Scenario = "hierarchy-traffic"
	t.Description = "Seeded, uneven host populations and traffic on the hierarchy; every subnet is active; no NAT."
	seed := int64(42017)
	t.Seed = &seed
	rng := rand.New(rand.NewSource(seed))
	templates := map[string]Source{}
	var subnetOrder []string
	for _, source := range t.Sources {
		if _, ok := templates[source.Subnet]; !ok {
			subnetOrder = append(subnetOrder, source.Subnet)
			templates[source.Subnet] = source
		}
	}
	var links []Link
	for _, link := range t.Links {
		if len(link.From) < 5 || link.From[:5] != "host-" {
			links = append(links, link)
		}
	}
	t.Links = links
	t.Sources = nil
	for subnetIndex, subnet := range subnetOrder {
		template := templates[subnet]
		prefix := netip.MustParsePrefix(subnet).Masked()
		base := prefix.Addr().As4()
		start := binary.BigEndian.Uint32(base[:])
		size := uint32(1) << uint(32-prefix.Bits())
		population := 3 + rng.Intn(10)
		active := 1 + rng.Intn(population)
		used := map[uint32]bool{}
		for i := 0; i < population; i++ {
			var offset uint32
			for {
				offset = 1 + uint32(rng.Intn(int(size-2)))
				if !used[offset] {
					used[offset] = true
					break
				}
			}
			var raw [4]byte
			binary.BigEndian.PutUint32(raw[:], start+offset)
			address := netip.AddrFrom4(raw).String()
			host := fmt.Sprintf("traffic-%02d-%02d", subnetIndex, i)
			path := append([]string{host}, template.Path[1:]...)
			initial := []uint8{64, 128, 255}[rng.Intn(3)]
			activity, packets := "silent", 0
			if i < active {
				activity, packets = "occasional", 1+rng.Intn(4)
				if i == 0 && active > 1 {
					activity, packets = "chatty", 30+rng.Intn(71)
				}
			}
			t.Links = append(t.Links, Link{host, path[1]})
			t.Sources = append(t.Sources, Source{Host: host, Subnet: subnet, OriginalAddress: address,
				ObservedAddress: address, Path: path, InitialTTL: initial,
				ObservedTTL: initial - uint8(len(path)-2), Packets: packets, PreviousMAC: template.PreviousMAC,
				Activity: activity})
		}
	}
	return t
}

// hierarchyTrafficDense preserves the original hosts and their existing traffic,
// activates silent hosts, then adds uniformly sampled hosts to each subnet.
func hierarchyTrafficDense() Truth {
	t := hierarchyTraffic()
	t.Scenario = "hierarchy-traffic-dense"
	t.Description = "The hierarchy-traffic population with silent hosts activated and additional hosts, for 16 active hosts per subnet; no NAT."
	rng := rand.New(rand.NewSource(42018))
	type group struct {
		template Source
		count    int
		used     map[uint32]bool
	}
	groups := map[string]*group{}
	var order []string
	for i := range t.Sources {
		source := &t.Sources[i]
		if source.Packets == 0 {
			source.Packets = 1 + rng.Intn(4)
			source.Activity = "occasional"
		}
		g := groups[source.Subnet]
		if g == nil {
			g = &group{template: *source, used: map[uint32]bool{}}
			groups[source.Subnet] = g
			order = append(order, source.Subnet)
		}
		g.count++
		raw := netip.MustParseAddr(source.OriginalAddress).As4()
		g.used[binary.BigEndian.Uint32(raw[:])] = true
	}
	for subnetIndex, subnet := range order {
		g := groups[subnet]
		prefix := netip.MustParsePrefix(subnet).Masked()
		raw := prefix.Addr().As4()
		start := binary.BigEndian.Uint32(raw[:])
		size := uint32(1) << uint(32-prefix.Bits())
		for g.count < 16 {
			value := start + 1 + uint32(rng.Intn(int(size-2)))
			if g.used[value] {
				continue
			}
			g.used[value] = true
			binary.BigEndian.PutUint32(raw[:], value)
			address := netip.AddrFrom4(raw).String()
			host := fmt.Sprintf("dense-%02d-%02d", subnetIndex, g.count)
			path := append([]string{host}, g.template.Path[1:]...)
			initial := []uint8{64, 128, 255}[rng.Intn(3)]
			t.Links = append(t.Links, Link{host, path[1]})
			t.Sources = append(t.Sources, Source{Host: host, Subnet: subnet, OriginalAddress: address,
				ObservedAddress: address, Path: path, InitialTTL: initial,
				ObservedTTL: initial - uint8(len(path)-2), Packets: 1 + rng.Intn(4),
				PreviousMAC: g.template.PreviousMAC, Activity: "occasional"})
			g.count++
		}
	}
	return t
}
