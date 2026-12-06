package synthetic_test

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/internal/synthetic"
)

func TestFullTrafficPopulation(t *testing.T) {
	truth, err := synthetic.Dataset("hierarchy-traffic-full")
	if err != nil {
		t.Fatal(err)
	}
	base, err := synthetic.Dataset("hierarchy")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(truth.Routes, base.Routes) || !reflect.DeepEqual(truth.CaptureLinks, base.CaptureLinks) {
		t.Fatal("full scenario changed topology")
	}
	subnets := make(map[string]int)
	for _, host := range base.Sources {
		subnets[host.Subnet] = 0
	}
	seen := make(map[netip.Addr]bool, len(truth.Sources))
	for _, host := range truth.Sources {
		prefix := netip.MustParsePrefix(host.Subnet).Masked()
		addr := netip.MustParseAddr(host.OriginalAddress)
		raw := addr.As4()
		start := prefix.Addr().As4()
		offset := binary.BigEndian.Uint32(raw[:]) - binary.BigEndian.Uint32(start[:])
		size := uint32(1) << uint(32-prefix.Bits())
		if !prefix.Contains(addr) || offset == 0 || offset >= size-1 || seen[addr] ||
			host.ObservedAddress != host.OriginalAddress || host.Packets != 3 || host.Translated ||
			int(host.InitialTTL-host.ObservedTTL) != len(host.Path)-2 || host.PreviousMAC == "" {
			t.Fatalf("invalid host %+v", host)
		}
		if _, ok := subnets[host.Subnet]; !ok {
			t.Fatalf("unexpected subnet %s", host.Subnet)
		}
		seen[addr] = true
		subnets[host.Subnet]++
	}
	if len(subnets) != 40 || len(truth.Sources) != 285360 {
		t.Fatalf("got %d subnets, %d hosts", len(subnets), len(truth.Sources))
	}
	for subnet, count := range subnets {
		prefix := netip.MustParsePrefix(subnet)
		want := (1 << uint(32-prefix.Bits())) - 2
		if count != want {
			t.Errorf("%s: got %d hosts, want %d", subnet, count, want)
		}
	}
}
