package synthetic

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
)

// hierarchyTrafficFull populates every conventional usable address on the
// hierarchy's source subnets, rather than sampling configured hosts.
func hierarchyTrafficFull() Truth {
	t := hierarchy()
	t.Scenario = "hierarchy-traffic-full"
	t.Description = "Every usable address on each hierarchy source subnet sends three packets; no NAT."
	seed := int64(42019)
	t.Seed = &seed
	rng := rand.New(rand.NewSource(seed))
	templates := make(map[string]Source)
	var order []string
	for _, source := range t.Sources {
		if _, ok := templates[source.Subnet]; !ok {
			templates[source.Subnet] = source
			order = append(order, source.Subnet)
		}
	}
	var links []Link
	for _, link := range t.Links {
		if !strings.HasPrefix(link.From, "host-") {
			links = append(links, link)
		}
	}
	t.Links = links
	t.Sources = nil
	for subnetIndex, subnet := range order {
		template := templates[subnet]
		prefix := netip.MustParsePrefix(subnet).Masked()
		base := prefix.Addr().As4()
		start := binary.BigEndian.Uint32(base[:])
		size := uint32(1) << uint(32-prefix.Bits())
		for offset := uint32(1); offset < size-1; offset++ {
			var raw [4]byte
			binary.BigEndian.PutUint32(raw[:], start+offset)
			address := netip.AddrFrom4(raw).String()
			host := fmt.Sprintf("full-%02d-%d", subnetIndex, offset)
			path := append([]string{host}, template.Path[1:]...)
			initial := []uint8{64, 128, 255}[rng.Intn(3)]
			t.Links = append(t.Links, Link{host, path[1]})
			t.Sources = append(t.Sources, Source{Host: host, Subnet: subnet, OriginalAddress: address,
				ObservedAddress: address, Path: path, InitialTTL: initial,
				ObservedTTL: initial - uint8(len(path)-2), Packets: 3,
				PreviousMAC: template.PreviousMAC, Activity: "occasional"})
		}
	}
	return t
}
