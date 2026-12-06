package reporter

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/databeast/goatherd/internal/discovery"
)

const svgReport = `{
  "@type":"schema:Dataset", "name":"Goatherd network discovery report",
  "capture":{"status":"completed","source":"a<&\".pcap","packets":12,"pcap_stats":null,"pcap_stats_unavailable":"offline"},
  "upstream_mac":"02:00:00:00:00:01","selection":"configured","upstream_arp_ips":[],
  "forwarded_packets":10,"unknown_ttl_packets":2,
  "overall":{"candidate_prefix":"10.0.0.0/23","packets":10,"distinct_source_addresses":4},
  "hop_layers":[
    {"candidate_prefix":"10.0.0.0/24","estimated_prior_hops":1,"packets":9,"distinct_source_addresses":2},
    {"candidate_prefix":"10.0.1.0/25","estimated_prior_hops":2,"packets":1,"distinct_source_addresses":2}
  ],
  "previous_hops":[{"mac":"02:00:00:00:00:02","overall":{"candidate_prefix":"10.0.0.0/23"},
    "toward_upstream_hop_layers":[{"candidate_prefix":"10.0.0.0/24","estimated_prior_hops":1}],
    "subnet_hierarchy":[{"candidate_prefix":"10.0.0.0/23","depth":1,"kind":"range","boundary_source_observed":false,
      "distinct_source_addresses":4,"depth_evidence":[{"estimated_prior_hops":1,"distinct_source_addresses":2},{"estimated_prior_hops":2,"distinct_source_addresses":2}],
      "children":[
        {"candidate_prefix":"10.0.0.0/24","depth":1,"kind":"subnet","depth_weight":1,"boundary_source_observed":false,
         "distinct_source_addresses":2,"depth_evidence":[{"estimated_prior_hops":1,"distinct_source_addresses":2}],
         "possible_nat_gateways":[{"address":"10.0.0.9","estimated_prior_hops":[1,2],"assumed_initial_ttls":[64,128]}]},
        {"candidate_prefix":"10.0.1.0/25","depth":2,"kind":"subnet","depth_weight":1,"boundary_source_observed":true,
         "distinct_source_addresses":2,"depth_evidence":[{"estimated_prior_hops":2,"distinct_source_addresses":2}]}]}]}]
}`

func svgClassCounts(t *testing.T, content string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	decoder := xml.NewDecoder(strings.NewReader(content))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid SVG XML: %v", err)
		}
		if element, ok := token.(xml.StartElement); ok {
			for _, attr := range element.Attr {
				if attr.Name.Local == "class" {
					counts[attr.Value]++
				}
			}
		}
	}
	return counts
}

func TestWriteSummarySVG(t *testing.T) {
	var out bytes.Buffer
	if err := WriteSummarySVG(&out, strings.NewReader(svgReport)); err != nil {
		t.Fatal(err)
	}
	content := out.String()
	for _, expected := range []string{
		`xmlns="http://www.w3.org/2000/svg"`, "10.0.0.0/23 range, depth 1, weight n/a",
		"10.0.0.0/24 subnet, depth 1, weight 1.00", "(hops:sources 1:2 2:2)",
		"boundary source observed", "possible NAT gateway 10.0.0.9 (hops 1,2; initial TTLs 64,128)",
		"subnet D1 2 src NAT?", "Depth 1", "Depth 2",
		"02:00:00:00:00:02", "Capture statistics unavailable: offline", "a&lt;&amp;&#34;.pcap",
		"not network links or packet paths",
	} {
		if !strings.Contains(content, expected) {
			t.Errorf("missing %q in SVG:\n%s", expected, content)
		}
	}
	svgClassCounts(t, content)
	if err := WriteSummarySVG(failingWriter{}, strings.NewReader(svgReport)); !errors.Is(err, errWrite) {
		t.Fatalf("writer error: %v", err)
	}
}

func TestSVGHierarchyRelationships(t *testing.T) {
	var out bytes.Buffer
	if err := WriteSummarySVG(&out, strings.NewReader(svgReport)); err != nil {
		t.Fatal(err)
	}
	for class, expected := range map[string]int{
		"hierarchy-root-node": 1, "hierarchy-range-node": 1, "hierarchy-subnet-node": 2,
		"hierarchy-edge": 3, "upstream-scope-edge": 1, "depth-guide": 2,
		"overview-subnet": 2, "overview-range": 1, "overview-edge": 3,
	} {
		if got := svgClassCounts(t, out.String())[class]; got != expected {
			t.Errorf("%s: got %d, want %d", class, got, expected)
		}
	}
}

// treeNodes returns each drawn hierarchy node's data attributes by prefix.
func treeNodes(t *testing.T, content string) map[string]map[string]string {
	t.Helper()
	nodes := map[string]map[string]string{}
	decoder := xml.NewDecoder(strings.NewReader(content))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, attr := range element.Attr {
			attrs[attr.Name.Local] = attr.Value
		}
		if attrs["class"] == "hierarchy-node" {
			nodes[attrs["data-prefix"]] = attrs
		}
	}
	return nodes
}

func TestSVGTreeLayout(t *testing.T) {
	var out bytes.Buffer
	if err := WriteSummarySVG(&out, strings.NewReader(svgReport)); err != nil {
		t.Fatal(err)
	}
	nodes := treeNodes(t, out.String())
	parent, left, right := nodes["10.0.0.0/23"], nodes["10.0.0.0/24"], nodes["10.0.1.0/25"]
	if parent == nil || left == nil || right == nil {
		t.Fatalf("missing tree nodes: %v", nodes)
	}
	x := func(n map[string]string) float64 {
		var v float64
		if _, err := fmt.Sscan(n["data-x"], &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	// Siblings sit side by side, with their range centred above them.
	if !(x(left) < x(parent) && x(parent) < x(right)) {
		t.Fatalf("children are not side by side under their range: %v %v %v", x(left), x(parent), x(right))
	}
	// A range sits above its depth; subnets sit on their own depth's row.
	if parent["data-row"] != "2" || left["data-row"] != "3" || right["data-row"] != "5" {
		t.Fatalf("unexpected rows: range %s, depth-1 subnet %s, depth-2 subnet %s",
			parent["data-row"], left["data-row"], right["data-row"])
	}
}

func TestSVGWidensForWideTrees(t *testing.T) {
	var children []string
	for i := 0; i < 12; i++ {
		children = append(children, fmt.Sprintf(`{"candidate_prefix":"10.0.%d.0/24","depth":2,"kind":"subnet",
			"distinct_source_addresses":2,"depth_evidence":[{"estimated_prior_hops":2,"distinct_source_addresses":2}]}`, i))
	}
	report := strings.Replace(svgReport, `"subnet_hierarchy":[`, `"subnet_hierarchy":[{"candidate_prefix":"10.0.0.0/20","depth":1,"kind":"range",
		"distinct_source_addresses":24,"depth_evidence":[{"estimated_prior_hops":1,"distinct_source_addresses":1},{"estimated_prior_hops":2,"distinct_source_addresses":24}],
		"children":[`+strings.Join(children, ",")+`]},`, 1)
	var out bytes.Buffer
	if err := WriteSummarySVG(&out, strings.NewReader(report)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `width="1200"`) || len(treeNodes(t, out.String())) < 12 {
		t.Fatal("wide tree did not widen the canvas")
	}
}

func TestSVGSummaryRoundTrip(t *testing.T) {
	a := discovery.New(6)
	dst := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	prev := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	for _, item := range []struct {
		ip  string
		ttl uint8
	}{{"10.0.0.1", 63}, {"10.0.0.200", 63}, {"10.0.1.1", 62}, {"10.0.1.100", 62}} {
		a.ObserveIPv4Ethernet(prev, dst, net.ParseIP(item.ip), net.IPv4(8, 8, 8, 8), item.ttl)
	}
	report, err := a.Report(dst)
	if err != nil {
		t.Fatal(err)
	}
	var jsonld, svg bytes.Buffer
	if err := WriteSummary(&jsonld, "jsonld", report); err != nil {
		t.Fatal(err)
	}
	if err := WriteSummarySVG(&svg, &jsonld); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"10.0.0.0/23 range, depth 1", "10.0.0.0/24 subnet, depth 1", "10.0.1.0/25 subnet, depth 2"} {
		if !strings.Contains(svg.String(), expected) {
			t.Errorf("missing %q in SVG", expected)
		}
	}
}

func TestWriteSummarySVGRejectsInvalidReports(t *testing.T) {
	for _, input := range []string{
		`{}`,
		`{"@type":"schema:Dataset","inference_error":"no gateway"}`,
		strings.Replace(svgReport, `"candidate_prefix":"10.0.0.0/23"`, `"candidate_prefix":"bad"`, 1),
		strings.Replace(svgReport, `"candidate_prefix":"10.0.0.0/23"`, `"bits":[],"candidate_prefix":"10.0.0.0/23"`, 1),
		strings.Replace(svgReport, `"candidate_prefix":"10.0.1.0/25","depth":2`, `"candidate_prefix":"10.0.2.0/25","depth":2`, 1),
		strings.Replace(svgReport, `"kind":"range"`, `"kind":"router"`, 1),
		strings.Replace(svgReport, `"depth":2`, `"depth":3`, 1),
		strings.Replace(svgReport, `"depth_weight":1,`, `"depth_weight":2,`, 1),
		strings.Replace(svgReport, `"address":"10.0.0.9"`, `"address":"10.0.1.9"`, 1),
		svgReport + `{}`,
		`{`,
	} {
		var out bytes.Buffer
		if err := WriteSummarySVG(&out, strings.NewReader(input)); err == nil {
			t.Errorf("accepted invalid report: %s", input)
		}
		if out.Len() != 0 {
			t.Error("invalid report produced output")
		}
	}
}

func TestSVGWrapsLongText(t *testing.T) {
	input := strings.Replace(svgReport, `a<&\".pcap`, strings.Repeat("x", 250), 1)
	var out bytes.Buffer
	if err := WriteSummarySVG(&out, strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), strings.Repeat("x", 110)) || strings.Contains(out.String(), strings.Repeat("x", 111)) {
		t.Fatal("long text was not wrapped")
	}
}
