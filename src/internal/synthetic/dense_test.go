package synthetic_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

func TestDenseTrafficPairedComparison(t *testing.T) {
	baseline, err := synthetic.Dataset("hierarchy-traffic")
	if err != nil {
		t.Fatal(err)
	}
	dense, err := synthetic.Dataset("hierarchy-traffic-dense")
	if err != nil {
		t.Fatal(err)
	}
	again, err := synthetic.Dataset("hierarchy-traffic-dense")
	if err != nil {
		t.Fatal(err)
	}
	firstJSON, err := json.Marshal(dense)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := json.Marshal(again)
	if err != nil || !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("dense manifest is not deterministic")
	}
	if !reflect.DeepEqual(baseline.Routes, dense.Routes) || !reflect.DeepEqual(baseline.CaptureLinks, dense.CaptureLinks) {
		t.Fatal("topology differs from baseline")
	}
	hosts := map[string]synthetic.Source{}
	counts := map[string]int{}
	for _, host := range dense.Sources {
		prefix, err := netip.ParsePrefix(host.Subnet)
		if err != nil {
			t.Fatal(err)
		}
		addr, err := netip.ParseAddr(host.OriginalAddress)
		if err != nil || !prefix.Contains(addr) || host.ObservedAddress != host.OriginalAddress ||
			host.Packets <= 0 || hosts[host.OriginalAddress].Host != "" {
			t.Fatalf("invalid dense host: %+v", host)
		}
		hosts[host.OriginalAddress] = host
		counts[host.Subnet]++
	}
	if len(counts) != 40 || len(dense.Sources) != 640 {
		t.Fatalf("unexpected population: %d hosts, %d subnets", len(dense.Sources), len(counts))
	}
	for subnet, count := range counts {
		if count != 16 {
			t.Fatalf("%s has %d speaking hosts, want 16", subnet, count)
		}
	}
	for _, original := range baseline.Sources {
		got, ok := hosts[original.OriginalAddress]
		if !ok {
			t.Fatalf("original host disappeared: %+v", original)
		}
		if original.Packets == 0 {
			original.Packets = got.Packets
			original.Activity = got.Activity
		}
		if !reflect.DeepEqual(original, got) {
			t.Fatalf("original host changed beyond activity: got %+v want %+v", got, original)
		}
	}
	var capture, repeat bytes.Buffer
	if err := synthetic.WritePCAP(&capture, dense); err != nil {
		t.Fatal(err)
	}
	if err := synthetic.WritePCAP(&repeat, again); err != nil || !bytes.Equal(capture.Bytes(), repeat.Bytes()) {
		t.Fatalf("dense capture is not deterministic: %v", err)
	}
	path := filepath.Join(t.TempDir(), "dense.pcap")
	if err := os.WriteFile(path, capture.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	a := discovery.New(6)
	if err := collector.Observe(context.Background(), path, "", a); err != nil {
		t.Fatal(err)
	}
	report, err := a.Report(nil)
	if err != nil {
		t.Fatal(err)
	}
	eval, err := synthetic.Evaluate(dense, report)
	if err != nil {
		t.Fatal(err)
	}
	if eval.ObservedHosts != 640 || eval.ConfiguredHosts != 640 || eval.ActiveSubnets != 40 ||
		eval.SilentHosts != 0 || eval.HierarchyLeafIPv4Addresses != 292288 || eval.HierarchyOutsideConfigured != 6848 {
		t.Fatalf("unexpected dense evaluation: %+v", eval)
	}
	if !reflect.DeepEqual(eval.Hierarchy, jaggedHierarchyResult) {
		t.Fatalf("unexpected dense hierarchy: %+v", eval.Hierarchy)
	}
	for _, depth := range eval.Depths {
		if uint64(depth.Packets) != depth.MatchingPackets {
			t.Fatalf("incorrect hop estimate: %+v", depth)
		}
	}
	t.Logf("dense hierarchy %d nodes, %d false positives, leaf addresses outside configured %d",
		eval.Hierarchy.Nodes, eval.Hierarchy.FalsePositives, eval.HierarchyOutsideConfigured)
}
