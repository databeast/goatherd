package synthetic_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

func TestFullTrafficDiscovery(t *testing.T) {
	if os.Getenv("GOATHERD_FULL_BASELINE") != "1" {
		t.Skip("set GOATHERD_FULL_BASELINE=1 to run the full capture baseline")
	}
	truth, err := synthetic.Dataset("hierarchy-traffic-full")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "full.pcap")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writeErr := synthetic.WritePCAP(file, truth)
	closeErr := file.Close()
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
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
	if eval.ConfiguredHosts != 285360 || eval.ObservedHosts != 285360 || eval.SilentHosts != 0 ||
		eval.ConfiguredSubnets != 40 || report.ForwardedPackets != 856080 || report.UnknownTTL != 0 {
		t.Fatalf("unexpected full baseline: %+v", eval)
	}
	if !reflect.DeepEqual(eval.Hierarchy, jaggedHierarchyResult) || eval.HierarchyOutsideConfigured != 6848 {
		t.Fatalf("full hierarchy baseline changed: %+v; outside configured %d", eval.Hierarchy, eval.HierarchyOutsideConfigured)
	}
	for _, depth := range eval.Depths {
		if uint64(depth.Packets) != depth.MatchingPackets {
			t.Fatalf("incorrect depth: %+v", depth)
		}
	}
	if eval.Hierarchy.NATLeads != 0 {
		t.Fatalf("NAT lead in a no-NAT baseline: %d", eval.Hierarchy.NATLeads)
	}
}
