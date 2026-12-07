package discovery

import (
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
)

type rankedObservation struct {
	address string
	mac     byte
	ttl     uint8
}

// rankingReport observes each source once toward upstream 02:00:00:00:00:01.
// A non-zero mac sets previous hop 02:00:00:00:00:<mac>.
func rankingReport(t *testing.T, observations []rankedObservation) Report {
	t.Helper()
	a := New(6)
	dst := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for _, obs := range observations {
		var prev net.HardwareAddr
		if obs.mac != 0 {
			prev = net.HardwareAddr{2, 0, 0, 0, 0, obs.mac}
		}
		a.ObserveIPv4Ethernet(prev, dst, net.ParseIP(obs.address), net.IPv4(8, 8, 8, 8), obs.ttl)
	}
	report, err := a.Report(dst)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func hierarchyFor(t *testing.T, report Report, mac string) []HierarchyNode {
	t.Helper()
	for _, hop := range report.PreviousHops {
		if hop.MAC == mac {
			return hop.Hierarchy
		}
	}
	t.Fatalf("no previous hop %s", mac)
	return nil
}

func flattenHierarchy(nodes []HierarchyNode, indent string) []string {
	var lines []string
	for _, node := range nodes {
		lines = append(lines, fmt.Sprintf("%s%s %s D%d", indent, node.Prefix, node.Kind, node.Depth))
		lines = append(lines, flattenHierarchy(node.Children, indent+"  ")...)
	}
	return lines
}

func TestHierarchyNestsLayersByTTLStep(t *testing.T) {
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.1", 2, 63}, {"10.0.0.200", 2, 63},
		{"10.0.1.1", 2, 62}, {"10.0.1.100", 2, 62},
		{"10.0.1.130", 2, 61}, {"10.0.1.140", 2, 61},
	})
	nodes := hierarchyFor(t, report, "02:00:00:00:00:02")
	want := []string{
		"10.0.0.0/23 range D1",
		"  10.0.0.0/24 subnet D1",
		"  10.0.1.0/24 range D2",
		"    10.0.1.0/25 subnet D2",
		"    10.0.1.128/28 subnet D3",
	}
	if got := flattenHierarchy(nodes, ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if nodes[0].Weight != nil {
		t.Fatalf("root has no sibling to weigh against: %v", *nodes[0].Weight)
	}
	if w := nodes[0].Children[0].Weight; w == nil || *w != 1 {
		t.Fatalf("disjoint depths should weigh 1, got %v", w)
	}
}

func TestHierarchySameLayerGroupingsAreTransparent(t *testing.T) {
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.1", 2, 63}, {"10.0.0.200", 2, 63},
		{"10.0.1.1", 2, 62}, {"10.0.1.100", 2, 62},
		{"10.0.2.1", 2, 63}, {"10.0.2.50", 2, 63},
		{"10.0.3.1", 2, 62}, {"10.0.3.9", 2, 62},
	})
	want := []string{
		"10.0.0.0/22 range D1",
		"  10.0.0.0/24 subnet D1",
		"  10.0.1.0/25 subnet D2",
		"  10.0.2.0/26 subnet D1",
		"  10.0.3.0/28 subnet D2",
	}
	if got := flattenHierarchy(hierarchyFor(t, report, "02:00:00:00:00:02"), ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestHierarchyUncontradictedSingleDepthIsOneSubnet(t *testing.T) {
	var input []rankedObservation
	for i := 1; i <= 16; i++ {
		input = append(input, rankedObservation{fmt.Sprintf("10.0.0.%d", i), 2, 63})
		input = append(input, rankedObservation{fmt.Sprintf("10.0.0.%d", i+64), 2, 63})
	}
	want := []string{"10.0.0.0/25 subnet D1"}
	if got := flattenHierarchy(hierarchyFor(t, rankingReport(t, input), "02:00:00:00:00:02"), ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestHierarchyContradictedSubnetGrows(t *testing.T) {
	// 10.0.0.128 rules out 10.0.0.128/25; the /24 holding the same sources
	// is not contradicted, so it is the subnet.
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.128", 2, 63}, {"10.0.0.129", 2, 63}, {"10.0.0.200", 2, 63},
	})
	nodes := hierarchyFor(t, report, "02:00:00:00:00:02")
	if got := flattenHierarchy(nodes, ""); !reflect.DeepEqual(got, []string{"10.0.0.0/24 subnet D1"}) || nodes[0].Contradicted {
		t.Fatalf("got %v (%+v)", got, nodes)
	}
}

func TestHierarchyContradictedSubnetSplitsWhenNoParentSurvives(t *testing.T) {
	// Each depth's sources sit at boundaries of every CIDR available to them
	// below the enclosing range, so only the split remains.
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.4", 2, 63}, {"10.0.0.7", 2, 63}, {"10.0.0.8", 2, 62}, {"10.0.0.9", 2, 62},
	})
	want := []string{
		"10.0.0.0/28 range D1",
		"  10.0.0.4/32 host D1",
		"  10.0.0.7/32 host D1",
		"  10.0.0.8/32 host D2",
		"  10.0.0.9/32 host D2",
	}
	if got := flattenHierarchy(hierarchyFor(t, report, "02:00:00:00:00:02"), ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestHierarchyIgnoresPacketCounts(t *testing.T) {
	base := []rankedObservation{
		{"10.0.0.1", 2, 63}, {"10.0.0.200", 2, 63},
		{"10.0.1.1", 2, 62}, {"10.0.1.100", 2, 62},
	}
	chatty := append([]rankedObservation{}, base...)
	for i := 0; i < 500; i++ {
		chatty = append(chatty, rankedObservation{"10.0.1.1", 2, 62})
	}
	quiet := hierarchyFor(t, rankingReport(t, base), "02:00:00:00:00:02")
	loud := hierarchyFor(t, rankingReport(t, chatty), "02:00:00:00:00:02")
	if !reflect.DeepEqual(quiet, loud) {
		t.Fatalf("packet volume changed the hierarchy:\n%+v\n%+v", quiet, loud)
	}
}

func TestHierarchyNATLeadDoesNotFakeALayer(t *testing.T) {
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.5", 2, 63}, {"10.0.0.60", 2, 63}, {"10.0.0.130", 2, 63}, {"10.0.0.240", 2, 63},
		// A gateway's own traffic plus translated hosts one hop deeper, with
		// two initial TTLs.
		{"10.0.0.77", 2, 63}, {"10.0.0.77", 2, 62}, {"10.0.0.77", 2, 126},
	})
	nodes := hierarchyFor(t, report, "02:00:00:00:00:02")
	want := []string{"10.0.0.0/24 subnet D1"}
	if got := flattenHierarchy(nodes, ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	leads := nodes[0].NATLeads
	if len(leads) != 1 || leads[0].Address != "10.0.0.77" ||
		!reflect.DeepEqual(leads[0].Depths, []uint8{1, 2}) || !reflect.DeepEqual(leads[0].InitialTTLs, []uint8{64, 128}) {
		t.Fatalf("unexpected NAT leads: %+v", leads)
	}
	if !reflect.DeepEqual(nodes[0].Depths, []HierarchyDepth{{Hops: 1, Sources: 5}}) {
		t.Fatalf("NAT lead counted at a deeper depth: %+v", nodes[0].Depths)
	}
}

func TestHierarchyNATLeadFromMixedInitialTTL(t *testing.T) {
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.5", 2, 63}, {"10.0.0.60", 2, 63}, {"10.0.0.77", 2, 63}, {"10.0.0.77", 2, 127},
	})
	nodes := hierarchyFor(t, report, "02:00:00:00:00:02")
	if len(nodes) != 1 || len(nodes[0].NATLeads) != 1 || !reflect.DeepEqual(nodes[0].NATLeads[0].Depths, []uint8{1}) ||
		!reflect.DeepEqual(nodes[0].NATLeads[0].InitialTTLs, []uint8{64, 128}) {
		t.Fatalf("mixed initial TTLs at one depth not flagged: %+v", nodes)
	}
}

func TestHierarchyLoneDeeperAddressIsNotANATLead(t *testing.T) {
	// One address at one deeper depth matches a routed /32 as well as NAT.
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.5", 2, 63}, {"10.0.0.60", 2, 63}, {"10.0.0.77", 2, 62},
	})
	var leads int
	var visit func([]HierarchyNode)
	visit = func(nodes []HierarchyNode) {
		for _, node := range nodes {
			leads += len(node.NATLeads)
			visit(node.Children)
		}
	}
	visit(hierarchyFor(t, report, "02:00:00:00:00:02"))
	if leads != 0 {
		t.Fatal("a single-depth address was flagged as NAT")
	}
}

func TestHierarchySmallDeeperGroupDoesNotSplitSubnet(t *testing.T) {
	for _, tt := range []struct {
		name     string
		deeper   []string
		want     []string
		embedded []HierarchyEmbedded
	}{
		{"single deeper address", []string{"10.0.0.42"}, []string{"10.0.0.0/24 subnet D1"},
			[]HierarchyEmbedded{{Prefix: "10.0.0.42/32", Hops: 2, Sources: 1}}},
		{"deeper /31", []string{"10.0.0.40", "10.0.0.41"}, []string{"10.0.0.0/24 subnet D1"},
			[]HierarchyEmbedded{{Prefix: "10.0.0.40/31", Hops: 2, Sources: 2}}},
		{"deeper /29 is a layer", []string{"10.0.0.40", "10.0.0.47"}, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := []rankedObservation{{"10.0.0.5", 2, 63}, {"10.0.0.200", 2, 63}}
			for _, address := range tt.deeper {
				input = append(input, rankedObservation{address, 2, 62})
			}
			nodes := hierarchyFor(t, rankingReport(t, input), "02:00:00:00:00:02")
			if tt.want == nil {
				if len(nodes) != 1 || nodes[0].Kind != HierarchyRange {
					t.Fatalf("deeper /29 should start a layer: %v", flattenHierarchy(nodes, ""))
				}
				return
			}
			if got := flattenHierarchy(nodes, ""); !reflect.DeepEqual(got, tt.want) || !reflect.DeepEqual(nodes[0].Embedded, tt.embedded) {
				t.Fatalf("got %v embedded %+v; want %v %+v", got, nodes[0].Embedded, tt.want, tt.embedded)
			}
		})
	}
}

func TestHierarchySmallDeeperGroupOutsideShallowSpanIsALayer(t *testing.T) {
	report := rankingReport(t, []rankedObservation{{"10.0.0.5", 2, 63}, {"10.0.0.60", 2, 63}, {"10.0.0.200", 2, 62}})
	nodes := hierarchyFor(t, report, "02:00:00:00:00:02")
	if len(nodes) != 1 || nodes[0].Kind != HierarchyRange || len(nodes[0].Embedded) != 0 {
		t.Fatalf("deeper host outside the shallow subnet was absorbed: %v", flattenHierarchy(nodes, ""))
	}
}

func TestHierarchyHostIsNeverContradicted(t *testing.T) {
	report := rankingReport(t, []rankedObservation{{"10.0.0.1", 2, 63}, {"10.0.0.200", 2, 62}})
	for _, node := range hierarchyFor(t, report, "02:00:00:00:00:02")[0].Children {
		if node.Kind == HierarchyHost && node.Contradicted {
			t.Fatalf("host marked contradicted by its own address: %+v", node)
		}
	}
}

func TestHierarchyIsPerPreviousHop(t *testing.T) {
	report := rankingReport(t, []rankedObservation{
		{"10.0.0.1", 2, 62}, {"10.0.0.200", 2, 62},
		{"11.0.0.1", 3, 62}, {"11.0.0.200", 3, 62},
	})
	for mac, want := range map[string][]string{
		"02:00:00:00:00:02": {"10.0.0.0/24 subnet D2"},
		"02:00:00:00:00:03": {"11.0.0.0/24 subnet D2"},
	} {
		if got := flattenHierarchy(hierarchyFor(t, report, mac), ""); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %v, want %v", mac, got, want)
		}
	}
}

func TestDepthWeightIsBoundedAndDeterministic(t *testing.T) {
	// Shares of 1/10 summed in different orders drift by an ulp; the weight
	// must still be reproducible and inside [0, 1].
	var a, b []HierarchyDepth
	for hops := uint8(1); hops <= 10; hops++ {
		a = append(a, HierarchyDepth{Hops: hops, Sources: 3})
		b = append(b, HierarchyDepth{Hops: hops + 10, Sources: 7})
	}
	first := depthWeight(a, b)
	if first == nil || *first < 0 || *first > 1 {
		t.Fatalf("weight out of range: %v", first)
	}
	for i := 0; i < 200; i++ {
		if got := depthWeight(a, b); *got != *first {
			t.Fatalf("run %d: weight %v differs from %v", i, *got, *first)
		}
	}
	if same := depthWeight(a, a); *same != 0 {
		t.Fatalf("identical distributions weight = %v, want 0", *same)
	}
}
