package synthetic_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

// TestEdgeCoreHierarchies pins the hierarchy on the fixtures whose speakers
// all sit behind edge, now that every router has a configured route.
func TestEdgeCoreHierarchies(t *testing.T) {
	type layer struct{ hops, configured, matched int }
	for scenario, want := range map[string]struct {
		layers []layer
		top    int
	}{
		"routed-subnets": {[]layer{{1, 2, 2}, {2, 2, 2}, {3, 1, 1}}, 3},
		"translated":     {[]layer{{1, 2, 2}, {2, 2, 2}, {3, 1, 1}}, 3},
		// The routed /32 is finer than /30, so it is embedded, not a layer.
		"routed-host":    {[]layer{{1, 2, 2}, {2, 3, 2}, {3, 1, 1}}, 1},
		"return-traffic": {[]layer{{1, 2, 2}, {2, 2, 2}, {3, 1, 1}}, 3},
	} {
		t.Run(scenario, func(t *testing.T) {
			truth, err := synthetic.Dataset(scenario)
			if err != nil {
				t.Fatal(err)
			}
			var capture bytes.Buffer
			if err := synthetic.WritePCAP(&capture, truth); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), scenario+".pcap")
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
			h := eval.Hierarchy
			if h.FalsePositives != 0 || h.DepthsRecoveredFromTop != want.top || len(h.Depths) != len(want.layers) ||
				eval.HierarchyOutsideConfigured != 0 {
				t.Fatalf("unexpected hierarchy: %+v", h)
			}
			for i, l := range want.layers {
				got := h.Depths[i]
				if int(got.Depth) != l.hops || got.Configured != l.configured || got.SourceSetMatches != l.matched {
					t.Errorf("layer %d: %+v, want %+v", i, got, l)
				}
			}
		})
	}
}
