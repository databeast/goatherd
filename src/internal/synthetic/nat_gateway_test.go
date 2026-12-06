package synthetic_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

func TestNATGatewayDoesNotFragmentItsSubnet(t *testing.T) {
	truth, err := synthetic.Dataset("nat-gateway")
	if err != nil {
		t.Fatal(err)
	}
	var capture bytes.Buffer
	if err := synthetic.WritePCAP(&capture, truth); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "nat-gateway.pcap")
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
	eval, err := synthetic.Evaluate(truth, report)
	if err != nil {
		t.Fatal(err)
	}
	// The previous hop's root range recovers edge's route by source set.
	want := synthetic.HierarchyEvaluation{Nodes: 3, FalsePositives: 0, NATLeads: 1, TranslatedNATLeads: 1,
		Depths: []synthetic.HierarchyDepthResult{
			{Depth: 1, Configured: 2, SourceSetMatches: 2, ExactMatches: 1},
			{Depth: 2, Configured: 1, SourceSetMatches: 1, ExactMatches: 1},
		}, DepthsRecoveredFromTop: 2}
	if !reflect.DeepEqual(eval.Hierarchy, want) {
		t.Fatalf("unexpected NAT gateway hierarchy: %+v", eval.Hierarchy)
	}
	subnet := report.PreviousHops[0].Hierarchy[0].Children[0]
	if subnet.Prefix != "10.10.0.0/24" || len(subnet.NATLeads) != 1 || subnet.NATLeads[0].Address != "10.10.0.77" ||
		!reflect.DeepEqual(subnet.NATLeads[0].Depths, []uint8{1, 2}) || !reflect.DeepEqual(subnet.NATLeads[0].InitialTTLs, []uint8{64, 128}) {
		t.Fatalf("NAT lead not reported on its subnet: %+v", subnet)
	}
}
