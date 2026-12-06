package synthetic_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

func TestHierarchyGroundTruthAndDiscovery(t *testing.T) {
	truth, err := synthetic.Dataset("hierarchy")
	if err != nil {
		t.Fatal(err)
	}
	if truth.HasNAT || len(truth.CaptureLinks) != 2 || len(truth.Sources) != 80 {
		t.Fatalf("unexpected topology: %d sources, %+v", len(truth.Sources), truth.CaptureLinks)
	}
	routes := map[string]string{}
	for _, route := range truth.Routes {
		routes[route.Router] = route.Prefix
	}
	if len(routes) != 25 {
		t.Fatalf("expected 25 distinct routers with routes, got %d", len(routes))
	}
	for branch := 0; branch < 2; branch++ {
		top := fmt.Sprintf("top-%d", branch)
		if routes[top] != fmt.Sprintf("%d.0.0.0/8", 10+branch) {
			t.Fatalf("incorrect /8 route: %s", routes[top])
		}
	}
	links := map[synthetic.Link]bool{}
	for _, link := range truth.Links {
		if links[link] {
			t.Fatalf("duplicate link: %+v", link)
		}
		links[link] = true
	}
	subnets := map[string]bool{}
	byMAC := map[string][]synthetic.Source{}
	byDepth := map[uint8][]synthetic.Source{}
	for _, source := range truth.Sources {
		network, err := netip.ParsePrefix(source.Subnet)
		if err != nil {
			t.Fatal(err)
		}
		addr, err := netip.ParseAddr(source.OriginalAddress)
		if err != nil || !network.Contains(addr) || source.OriginalAddress != source.ObservedAddress || source.Translated {
			t.Fatalf("invalid source: %+v", source)
		}
		subnets[source.Subnet] = true
		if len(source.Path) < 3 || source.Path[0] != source.Host || source.Path[len(source.Path)-1] != "core" {
			t.Fatalf("invalid path: %+v", source.Path)
		}
		for i := 1; i < len(source.Path); i++ {
			if !links[synthetic.Link{From: source.Path[i-1], To: source.Path[i]}] {
				t.Fatalf("missing link in path: %+v", source.Path)
			}
		}
		for _, router := range source.Path[1 : len(source.Path)-1] {
			prefix, ok := routes[router]
			if !ok {
				t.Fatalf("missing router route %s", router)
			}
			route := netip.MustParsePrefix(prefix)
			if !route.Contains(network.Addr()) || route.Bits() > network.Bits() {
				t.Fatalf("route %s does not contain subnet %s", route, network)
			}
		}
		if int(source.InitialTTL-source.ObservedTTL) != len(source.Path)-2 {
			t.Fatalf("TTL and path disagree: %+v", source)
		}
		byMAC[source.PreviousMAC] = append(byMAC[source.PreviousMAC], source)
		depth := source.InitialTTL - source.ObservedTTL
		byDepth[depth] = append(byDepth[depth], source)
	}
	prefixCounts := map[int]int{}
	for subnet := range subnets {
		prefixCounts[netip.MustParsePrefix(subnet).Bits()]++
	}
	if len(subnets) != 40 || prefixCounts[16] != 4 || prefixCounts[20] != 3 || prefixCounts[21] != 1 ||
		prefixCounts[22] != 3 || prefixCounts[24] != 20 || prefixCounts[25] != 3 || prefixCounts[26] != 6 {
		t.Fatalf("unexpected leaf networks: %+v", prefixCounts)
	}
	maxDepth := 0
	for depth := range byDepth {
		if int(depth) > maxDepth {
			maxDepth = int(depth)
		}
	}
	if len(byDepth) != 6 || maxDepth != 6 {
		t.Fatalf("expected sources at depths 1 to 6, got %d depths", len(byDepth))
	}
	var pcap, repeat bytes.Buffer
	if err := synthetic.WritePCAP(&pcap, truth); err != nil {
		t.Fatal(err)
	}
	if err := synthetic.WritePCAP(&repeat, truth); err != nil || !bytes.Equal(pcap.Bytes(), repeat.Bytes()) {
		t.Fatalf("capture is not deterministic: %v", err)
	}
	path := filepath.Join(t.TempDir(), "hierarchy.pcap")
	if err := os.WriteFile(path, pcap.Bytes(), 0600); err != nil {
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
	checkLayer(t, report.Overall, truth.Sources)
	treePrefixes := map[string]bool{}
	var visit func(discovery.PrefixNode)
	visit = func(node discovery.PrefixNode) {
		treePrefixes[node.Prefix] = true
		for _, child := range node.Children {
			visit(child)
		}
	}
	visit(report.Overall.Topology)
	for subnet := range subnets {
		if !treePrefixes[subnet] {
			t.Errorf("configured subnet %s not found among evidence tree candidates", subnet)
		}
	}
	if report.Overall.Prefix != "10.0.0.0/7" {
		t.Errorf("unexpected summary grouping: %s", report.Overall.Prefix)
	}
	if report.UpstreamMAC != truth.UpstreamMAC || report.Selection != "observed" || report.UnknownTTL != 0 ||
		len(report.PreviousHops) != 2 || len(report.Layers) != len(byDepth) {
		t.Fatalf("unexpected capture or depth groups: %+v", report)
	}
	for _, layer := range report.Layers {
		if layer.Hops == nil {
			t.Fatal("unexpected unknown depth")
		}
		checkLayer(t, layer, byDepth[*layer.Hops])
	}
	for _, previous := range report.PreviousHops {
		sources, ok := byMAC[previous.MAC]
		if !ok || previous.TowardUpstream == nil {
			t.Fatalf("unexpected previous hop: %s", previous.MAC)
		}
		checkLayer(t, *previous.TowardUpstream, sources)
		expectedPrefix := map[string]string{
			"02:00:00:00:00:02": "10.0.0.0/10",
			"02:00:00:00:00:03": "11.0.0.0/10",
		}[previous.MAC]
		if previous.TowardUpstream.Prefix != expectedPrefix {
			t.Errorf("previous hop %s grouping %s, expected %s", previous.MAC, previous.TowardUpstream.Prefix, expectedPrefix)
		}
		for _, layer := range previous.HopLayers {
			if layer.Hops == nil {
				t.Fatal("unexpected unknown depth")
			}
			var matching []synthetic.Source
			for _, source := range sources {
				if source.InitialTTL-source.ObservedTTL == *layer.Hops {
					matching = append(matching, source)
				}
			}
			checkLayer(t, layer, matching)
		}
		depths := map[uint8]bool{}
		for _, source := range sources {
			depths[source.InitialTTL-source.ObservedTTL] = true
		}
		if len(previous.HopLayers) != len(depths) {
			t.Fatalf("missing hop layers for %s", previous.MAC)
		}
		var leads int
		var visit func([]discovery.HierarchyNode)
		visit = func(nodes []discovery.HierarchyNode) {
			for _, node := range nodes {
				leads += len(node.NATLeads)
				visit(node.Children)
			}
		}
		visit(previous.Hierarchy)
		if leads != 0 {
			t.Errorf("false NAT lead in no-NAT hierarchy for %s", previous.MAC)
		}
	}
	eval, err := synthetic.Evaluate(truth, report)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(eval.Hierarchy, jaggedHierarchyResult) || eval.HierarchyOutsideConfigured != 6848 {
		t.Fatalf("unexpected hierarchy evaluation: %+v; outside configured %d", eval.Hierarchy, eval.HierarchyOutsideConfigured)
	}
}

// jaggedHierarchyResult is the hierarchy evaluation when every subnet's
// observed sources span it. The five merged-sibling nodes are same-depth
// siblings without boundary evidence between them: two region routers, two
// distribution routers, and three groups of subnets on one router.
var jaggedHierarchyResult = synthetic.HierarchyEvaluation{Nodes: 36, MergedSiblings: 5, Depths: []synthetic.HierarchyDepthResult{
	{Depth: 1, Configured: 4, SourceSetMatches: 4, ExactMatches: 2},
	{Depth: 2, Configured: 10, SourceSetMatches: 9, ExactMatches: 5},
	{Depth: 3, Configured: 20, SourceSetMatches: 10, ExactMatches: 6},
	{Depth: 4, Configured: 23, SourceSetMatches: 8, ExactMatches: 3},
	{Depth: 5, Configured: 6, SourceSetMatches: 2, ExactMatches: 1},
	{Depth: 6, Configured: 2, SourceSetMatches: 2, ExactMatches: 1},
}, DepthsRecoveredFromTop: 1}

func checkLayer(t *testing.T, layer discovery.Layer, sources []synthetic.Source) {
	t.Helper()
	if len(sources) == 0 {
		t.Fatal("unexpected layer without ground-truth sources")
	}
	addresses := map[string]bool{}
	var packets uint64
	for _, source := range sources {
		addresses[source.ObservedAddress] = true
		packets += uint64(source.Packets)
	}
	// Compute the smallest containing CIDR from sorted endpoints independently of discovery's variance mask.
	var sorted []netip.Addr
	for addr := range addresses {
		sorted = append(sorted, netip.MustParseAddr(addr))
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Less(sorted[j]) })
	bits := 32
	for bits > 0 && !netip.PrefixFrom(sorted[0], bits).Masked().Contains(sorted[len(sorted)-1]) {
		bits--
	}
	expected := netip.PrefixFrom(sorted[0], bits).Masked().String()
	if layer.Prefix != expected || layer.Packets != packets || layer.DistinctAddresses != len(addresses) {
		t.Errorf("layer got %s, %d packets, %d addresses; want %s, %d, %d",
			layer.Prefix, layer.Packets, layer.DistinctAddresses, expected, packets, len(addresses))
	}
}
