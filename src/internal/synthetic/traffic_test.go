package synthetic_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestHierarchyTrafficQuality(t *testing.T) {
	truth, err := synthetic.Dataset("hierarchy-traffic")
	if err != nil {
		t.Fatal(err)
	}

	repeatTruth, _ := synthetic.Dataset("hierarchy-traffic")
	first, _ := json.Marshal(truth)
	second, _ := json.Marshal(repeatTruth)
	if !bytes.Equal(first, second) || truth.Seed == nil {
		t.Fatal("truth manifest is not reproducible")
	}
	active := map[string]int{}
	population := map[string]int{}
	addresses := map[string]bool{}
	ttls := map[uint8]bool{}
	var expectedPackets int
	for _, host := range truth.Sources {
		network := netip.MustParsePrefix(host.Subnet)
		addr := netip.MustParseAddr(host.OriginalAddress)
		if !network.Contains(addr) || addresses[addr.String()] {
			t.Fatalf("invalid or duplicate host: %+v", host)
		}
		addresses[addr.String()] = true
		population[host.Subnet]++
		if host.Packets > 0 {
			active[host.Subnet]++
			expectedPackets += host.Packets
			ttls[host.InitialTTL] = true
		} else if host.Activity != "silent" {
			t.Fatalf("silent host has activity %q", host.Activity)
		}
	}
	if len(population) != 40 || len(active) != 40 || len(ttls) != 3 {
		t.Fatalf("expected 40 active subnets and 3 initial TTLs: %d %d %v", len(population), len(active), ttls)
	}
	single, variable, silent := 0, false, false
	for subnet, n := range population {
		if active[subnet] == 1 {
			single++
		}
		if n != 3 {
			variable = true
		}
		if active[subnet] < n {
			silent = true
		}
	}
	if single == 0 || !variable || !silent {
		t.Fatal("fixture lacks sparse or varied host activity")
	}
	var capture, repeated bytes.Buffer
	if err := synthetic.WritePCAP(&capture, truth); err != nil {
		t.Fatal(err)
	}
	if err := synthetic.WritePCAP(&repeated, truth); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(capture.Bytes(), repeated.Bytes()) {
		t.Fatal("pcap is not deterministic")
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(capture.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	var ips []string
	for {
		data, _, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
		if ip := packet.Layer(layers.LayerTypeIPv4); ip != nil {
			value := ip.(*layers.IPv4).SrcIP.String()
			seen[value]++
			ips = append(ips, value)
		}
	}
	if len(ips) != expectedPackets {
		t.Fatalf("got %d packets, expected %d", len(ips), expectedPackets)
	}
	for _, host := range truth.Sources {
		if seen[host.ObservedAddress] != host.Packets {
			t.Fatalf("packet count mismatch: %+v", host)
		}
	}
	switches := 0
	for i := 1; i < len(ips); i++ {
		if ips[i] != ips[i-1] {
			switches++
		}
	}
	if switches < len(ips)/2 {
		t.Fatalf("traffic not interleaved: %d transitions", switches)
	}
	path := filepath.Join(t.TempDir(), "traffic.pcap")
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
	evaluation, err := synthetic.Evaluate(truth, report)
	if err != nil {
		t.Fatal(err)
	}
	if evaluation.ConfiguredHosts != len(truth.Sources) || evaluation.ObservedHosts != len(seen) ||
		evaluation.SilentHosts != len(truth.Sources)-len(seen) ||
		evaluation.ActiveSubnets != 40 || evaluation.ConfiguredSubnets != 40 ||
		report.ForwardedPackets != uint64(expectedPackets) {
		t.Fatalf("incorrect evaluation totals: %+v", evaluation)
	}
	// The 6,848 addresses outside configured subnets are the gaps inside the
	// merged-sibling nodes.
	if evaluation.ConfiguredHosts != 288 || evaluation.ObservedHosts != 185 ||
		evaluation.ExactEvidenceSubnets != 29 || evaluation.EvidenceCandidates != 369 ||
		evaluation.ConfiguredIPv4Addresses != 285440 || evaluation.HierarchyLeafIPv4Addresses != 119653 ||
		evaluation.HierarchyOutsideConfigured != 6848 {
		t.Fatalf("seeded benchmark results changed: %+v", evaluation)
	}
	// Same-depth siblings without boundary evidence between them merge.
	if !reflect.DeepEqual(evaluation.Hierarchy, synthetic.HierarchyEvaluation{Nodes: 36, MergedSiblings: 5, Depths: []synthetic.HierarchyDepthResult{
		{Depth: 1, Configured: 4, SourceSetMatches: 4, ExactMatches: 1},
		{Depth: 2, Configured: 10, SourceSetMatches: 9, ExactMatches: 1},
		{Depth: 3, Configured: 20, SourceSetMatches: 10, ExactMatches: 4},
		{Depth: 4, Configured: 23, SourceSetMatches: 8, ExactMatches: 2},
		{Depth: 5, Configured: 6, SourceSetMatches: 2, ExactMatches: 1},
		{Depth: 6, Configured: 2, SourceSetMatches: 2, ExactMatches: 1},
	}, DepthsRecoveredFromTop: 1}) {
		t.Fatalf("unexpected sparse hierarchy: %+v", evaluation.Hierarchy)
	}
	for _, depth := range evaluation.Depths {
		if uint64(depth.Packets) != depth.MatchingPackets {
			t.Errorf("incorrect hop estimate: %+v", depth)
		}
	}
	again, err := synthetic.Evaluate(truth, report)
	if err != nil || !reflect.DeepEqual(evaluation, again) {
		t.Fatal("evaluation not deterministic")
	}
	bad := truth
	bad.Sources = append([]synthetic.Source(nil), truth.Sources...)
	for i := range bad.Sources {
		if bad.Sources[i].Packets > 0 {
			bad.Sources[i].Packets++
			break
		}
	}
	if _, err := synthetic.Evaluate(bad, report); err == nil {
		t.Fatal("mismatched capture and truth accepted")
	}
	t.Logf("hosts %d observed %d silent %d; evidence %d/40; hierarchy false positives %d, merged siblings %d",
		evaluation.ConfiguredHosts, evaluation.ObservedHosts, evaluation.SilentHosts,
		evaluation.ExactEvidenceSubnets, evaluation.Hierarchy.FalsePositives, evaluation.Hierarchy.MergedSiblings)
}

func TestEvaluationDetectsUnestimatedTTL(t *testing.T) {
	truth, err := synthetic.Dataset("routed-subnets")
	if err != nil {
		t.Fatal(err)
	}
	for i := range truth.Sources {
		truth.Sources[i].InitialTTL = 70
		truth.Sources[i].ObservedTTL = 70 - uint8(len(truth.Sources[i].Path)-2)
	}
	var capture bytes.Buffer
	if err := synthetic.WritePCAP(&capture, truth); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "unknown-ttl.pcap")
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
	evaluation, err := synthetic.Evaluate(truth, report)
	if err != nil {
		t.Fatal(err)
	}
	if report.UnknownTTL == 0 {
		t.Fatal("expected some unestimated TTL packets")
	}
	var matches, total uint64
	for _, depth := range evaluation.Depths {
		matches += depth.MatchingPackets
		total += uint64(depth.Packets)
	}
	if matches >= total {
		t.Fatalf("evaluation missed unestimated or misestimated hops: %d/%d", matches, total)
	}
}
