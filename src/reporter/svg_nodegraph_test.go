package reporter

import (
	"bytes"
	"encoding/xml"
	"io"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/databeast/goatherd/internal/discovery"
)

func TestOverviewDrawsRadialTree(t *testing.T) {
	summary := Summary{
		UpstreamMAC: "02:00:00:00:00:01",
		PreviousHops: []PreviousHopSummary{{
			MAC: "02:00:00:00:00:02",
			Hierarchy: []discovery.HierarchyNode{{Prefix: "10.0.0.0/22", Depth: 1, Kind: discovery.HierarchyRange, DistinctSources: 9,
				Children: []discovery.HierarchyNode{
					{Prefix: "10.0.0.0/24", Depth: 1, Kind: discovery.HierarchySubnet, DistinctSources: 4},
					{Prefix: "10.0.2.0/23", Depth: 2, Kind: discovery.HierarchyRange, DistinctSources: 5, Children: []discovery.HierarchyNode{
						{Prefix: "10.0.2.0/24", Depth: 2, Kind: discovery.HierarchySubnet, DistinctSources: 4},
						{Prefix: "10.0.3.7/32", Depth: 3, Kind: discovery.HierarchyHost, DistinctSources: 1},
					}},
				}}},
		}, {MAC: "02:00:00:00:00:03"}},
	}
	scopes := overviewScopes(summary)
	if len(scopes) != 1 || scopes[0].sources != 9 {
		t.Fatalf("incorrect overview scopes: %+v", scopes)
	}
	var body bytes.Buffer
	layout := svgLayout{body: &body, y: 42}
	layout.nodeGraph(summary, scopes)
	content := body.String()
	// Every node has an edge from its parent: sender to root, root to two
	// children, the inner range to its two children.
	if got := strings.Count(content, `class="overview-edge"`); got != 5 {
		t.Fatalf("got %d tree edges, want 5", got)
	}
	for _, expected := range []string{
		`class="overview-range"`, `class="overview-subnet"`, `class="overview-host"`,
		">10.0.0.0/24<", ">10.0.3.7/32<", ">10.0.2.0/23<",
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("missing %q", expected)
		}
	}
	for _, unwanted := range []string{"ring", "Depth", "(D"} {
		if strings.Contains(content, unwanted) {
			t.Errorf("nodegraph still contains %q", unwanted)
		}
	}
	// The inner range points between its children, so the tree branches.
	angles := map[string]float64{}
	centre := overviewPoint{}
	decoder := xml.NewDecoder(strings.NewReader("<svg>" + content + "</svg>"))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		element, ok := token.(xml.StartElement)
		if !ok || element.Name.Local != "circle" {
			continue
		}
		attrs := map[string]string{}
		for _, attr := range element.Attr {
			attrs[attr.Name.Local] = attr.Value
		}
		x, _ := strconv.ParseFloat(attrs["cx"], 64)
		y, _ := strconv.ParseFloat(attrs["cy"], 64)
		if attrs["class"] == "overview-sender" {
			centre = overviewPoint{x, y}
		}
		if prefix := attrs["data-prefix"]; prefix != "" {
			// Measure clockwise from the top, where the first leaf starts.
			angles[prefix] = math.Mod(math.Atan2(y-centre.y, x-centre.x)+math.Pi/2+2*math.Pi, 2*math.Pi)
		}
	}
	inner, a, b := angles["10.0.2.0/23"], angles["10.0.2.0/24"], angles["10.0.3.7/32"]
	if !(math.Min(a, b) < inner && inner < math.Max(a, b)) {
		t.Fatalf("inner range is not between its children: %.2f, %.2f, %.2f", a, inner, b)
	}
	if overviewLineWidth(8, 8) <= overviewLineWidth(1, 8) {
		t.Fatal("edge width does not reflect distinct sources")
	}
}

func TestOverviewPrecedesReportDetails(t *testing.T) {
	var out bytes.Buffer
	if err := WriteSummarySVG(&out, strings.NewReader(svgReport)); err != nil {
		t.Fatal(err)
	}
	content := out.String()
	if a, b := strings.Index(content, "RADIAL NETWORK OVERVIEW"), strings.Index(content, "CAPTURE CONTEXT"); a < 0 || b < a {
		t.Fatal("overview not at top of report")
	}
}
