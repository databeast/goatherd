package cmd

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/databeast/goatherd/reporter"
	"github.com/spf13/cobra"
)

// wallClockFields matches the report fields that record when the analysis ran;
// they legitimately differ between runs on the same capture.
var wallClockFields = regexp.MustCompile(`"(started_at|updated_at|duration_ms)":\s*("[^"]*"|\d+)`)

// TestStandaloneJSONLDFeedsSVGRepeatedly guards against depth_weight rounding
// above 1 or varying between runs, which made the svg validator reject the
// report intermittently.
func TestStandaloneJSONLDFeedsSVGRepeatedly(t *testing.T) {
	pcap := filepath.Join("..", "..", "synthetic-data", "hierarchy-traffic-dense.pcap")
	var first string
	for i := 0; i < 30; i++ {
		command := &cobra.Command{}
		command.SetContext(context.Background())
		var output bytes.Buffer
		command.SetOut(&output)
		command.Flags().String("pcap", pcap, "")
		command.Flags().String("interface", "eth0", "")
		command.Flags().String("upstream-mac", "", "")
		addCaptureModeFlags(command)
		command.Flags().Uint8("max-hops", 6, "")
		command.Flags().String("format", "jsonld", "")
		command.Flags().Bool("evidence", false, "")
		if err := standaloneMode(command, nil); err != nil {
			t.Fatalf("run %d: standalone: %v", i, err)
		}
		report := output.String()
		stable := wallClockFields.ReplaceAllString(report, `"$1":null`)
		if first == "" {
			first = stable
		} else if stable != first {
			t.Fatalf("run %d: JSON-LD report differs between runs", i)
		}
		var svg bytes.Buffer
		if err := reporter.WriteSummarySVG(&svg, strings.NewReader(report)); err != nil {
			t.Fatalf("run %d: svg: %v", i, err)
		}
	}
}
