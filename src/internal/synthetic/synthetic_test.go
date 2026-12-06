package synthetic_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
	"github.com/databeast/goatherd/reporter"
)

func TestKnownTopologyCaptures(t *testing.T) {
	captures := map[string][]byte{}
	for _, scenario := range []string{"routed-subnets", "translated", "routed-host"} {
		t.Run(scenario, func(t *testing.T) {
			truth, err := synthetic.Dataset(scenario)
			if err != nil {
				t.Fatal(err)
			}
			if truth.HasNAT != (scenario == "translated") || truth.Sources[len(truth.Sources)-1].Translated != truth.HasNAT {
				t.Fatalf("incorrect ground truth: %+v", truth)
			}
			var capture, repeated bytes.Buffer
			if err := synthetic.WritePCAP(&capture, truth); err != nil {
				t.Fatal(err)
			}
			if err := synthetic.WritePCAP(&repeated, truth); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(capture.Bytes(), repeated.Bytes()) {
				t.Fatal("capture is not deterministic")
			}
			captures[scenario] = append([]byte(nil), capture.Bytes()...)
			path := filepath.Join(t.TempDir(), "capture.pcap")
			if err := os.WriteFile(path, capture.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			analyzer := discovery.New(6)
			if err := collector.Observe(context.Background(), path, "", analyzer); err != nil {
				t.Fatal(err)
			}
			report, err := analyzer.Report(nil)
			if err != nil {
				t.Fatal(err)
			}
			wantPackets, wantAddresses := uint64(61), 7
			if scenario == "routed-subnets" {
				wantPackets, wantAddresses = 58, 6
			}
			if report.UpstreamMAC != truth.UpstreamMAC || report.Selection != "observed" ||
				report.ForwardedPackets != wantPackets || report.UnknownTTL != 0 ||
				report.Overall.Prefix != "10.0.0.0/14" || report.Overall.DistinctAddresses != wantAddresses {
				t.Fatalf("unexpected overall discovery: %+v", report)
			}
			expected := []struct {
				hops      uint8
				prefix    string
				packets   uint64
				addresses int
			}{{1, "10.1.0.0/24", 40, 2}, {2, "10.0.0.0/14", 13, 3}, {3, "10.3.0.0/24", 8, 2}}
			if scenario == "routed-subnets" {
				expected[1].prefix = "10.2.0.0/24"
				expected[1].packets = 10
				expected[1].addresses = 2
			}
			if len(report.Layers) != len(expected) {
				t.Fatalf("hop layers: %+v", report.Layers)
			}
			for i, want := range expected {
				layer := report.Layers[i]
				if layer.Hops == nil || *layer.Hops != want.hops || layer.Prefix != want.prefix ||
					layer.Packets != want.packets || layer.DistinctAddresses != want.addresses {
					t.Errorf("layer %d: %+v, want %+v", i, layer, want)
				}
			}
			if len(report.PreviousHops) != 1 || report.PreviousHops[0].MAC != truth.PreviousMAC {
				t.Fatalf("unexpected previous hop: %+v", report.PreviousHops)
			}
			// 10.1.0.42 is one address at one deeper depth: a translated host
			// and a routed /32 look the same, so it is embedded, not a NAT lead.
			var subnet discovery.HierarchyNode
			for _, node := range report.PreviousHops[0].Hierarchy[0].Children {
				if node.Prefix == "10.1.0.0/24" {
					subnet = node
				}
			}
			wantEmbedded := []discovery.HierarchyEmbedded{{Prefix: "10.1.0.42/32", Hops: 2, Sources: 1}}
			if scenario == "routed-subnets" {
				wantEmbedded = nil
			}
			if subnet.Kind != discovery.HierarchySubnet || len(subnet.NATLeads) != 0 || !reflect.DeepEqual(subnet.Embedded, wantEmbedded) {
				t.Fatalf("unexpected 10.1.0.0/24 subnet: %+v", subnet)
			}
			for _, source := range truth.Sources {
				if int(source.InitialTTL-source.ObservedTTL) != len(source.Path)-2 {
					t.Errorf("hop depth doesn't match path: %+v", source)
				}
				for i := 1; i < len(source.Path); i++ {
					found := false
					for _, link := range truth.Links {
						if link.From == source.Path[i-1] && link.To == source.Path[i] {
							found = true
						}
					}
					if !found {
						t.Errorf("missing link in path: %+v", source)
					}
				}
				_, subnet, err := net.ParseCIDR(source.Subnet)
				if err != nil || !subnet.Contains(net.ParseIP(source.OriginalAddress)) {
					t.Errorf("source outside configured subnet: %+v", source)
				}
			}
			var jsonld bytes.Buffer
			if err := reporter.WriteSummary(&jsonld, "jsonld", report); err != nil {
				t.Fatal(err)
			}
			var summary reporter.Summary
			if err := json.Unmarshal(jsonld.Bytes(), &summary); err != nil {
				t.Fatal(err)
			}
			if len(summary.Layers) != 3 || len(summary.PreviousHops) != 1 ||
				!reflect.DeepEqual(summary.PreviousHops[0].Hierarchy, report.PreviousHops[0].Hierarchy) {
				t.Fatalf("summary lost the hierarchy: %+v", summary.PreviousHops)
			}
		})
	}
	if len(captures) != 3 || !bytes.Equal(captures["translated"], captures["routed-host"]) {
		t.Fatal("NAT and routed-host cases should be observationally indistinguishable")
	}
}
