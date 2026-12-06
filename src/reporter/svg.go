package reporter

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/databeast/goatherd/internal/discovery"
)

// WriteSummarySVG renders a standalone JSON-LD summary without asserting topology.
func WriteSummarySVG(w io.Writer, input io.Reader) error {
	var doc struct {
		Type           string          `json:"@type"`
		Name           string          `json:"name"`
		Overall        json.RawMessage `json:"overall"`
		Layers         json.RawMessage `json:"hop_layers"`
		InferenceError string          `json:"inference_error"`
		Summary
	}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&doc); err != nil {
		return fmt.Errorf("read JSON-LD report: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("read JSON-LD report: unexpected trailing JSON value")
		}
		return fmt.Errorf("read JSON-LD report: %w", err)
	}
	if doc.InferenceError != "" {
		return fmt.Errorf("inference unavailable: %s", doc.InferenceError)
	}
	if doc.Type != "schema:Dataset" || doc.Name != "Goatherd network discovery report" ||
		len(doc.Overall) == 0 || string(doc.Overall) == "null" ||
		len(doc.Layers) == 0 || string(doc.Layers) == "null" {
		return fmt.Errorf("expected a Goatherd JSON-LD summary report with overall and hop_layers")
	}
	// Explicit fields above identify the document; decode them into the summary too.
	if err := json.Unmarshal(doc.Overall, &doc.Summary.Overall); err != nil {
		return fmt.Errorf("invalid overall candidate: %w", err)
	}
	if err := json.Unmarshal(doc.Layers, &doc.Summary.Layers); err != nil {
		return fmt.Errorf("invalid hop layers: %w", err)
	}
	var overallFields map[string]json.RawMessage
	if err := json.Unmarshal(doc.Overall, &overallFields); err != nil {
		return fmt.Errorf("invalid overall candidate: %w", err)
	}
	if _, evidence := overallFields["bits"]; evidence {
		return fmt.Errorf("expected a summary report, not an evidence dump")
	}
	if err := validateSVGCandidate(doc.Summary.Overall); err != nil {
		return err
	}
	for _, layer := range doc.Summary.Layers {
		if err := validateSVGCandidate(layer); err != nil {
			return err
		}
	}
	for _, hop := range doc.PreviousHops {
		if hop.TowardUpstream != nil {
			if err := validateSVGCandidate(*hop.TowardUpstream); err != nil {
				return err
			}
		}
		for _, layer := range hop.HopLayers {
			if err := validateSVGCandidate(layer); err != nil {
				return err
			}
		}
		if err := validateHierarchy(hop.Hierarchy, nil); err != nil {
			return err
		}
	}

	var body bytes.Buffer
	s := svgLayout{body: &body, y: 42}
	s.text("Goatherd | Logical subnet hierarchy", "title")
	s.text("Posited logical networks by previous Ethernet hop, from TTL steps and boundary evidence.", "subtitle")
	s.space(12)
	s.nodeGraph(doc.Summary, overviewScopes(doc.Summary))
	s.space(12)
	s.space(12)
	s.text("CAPTURE CONTEXT", "heading")
	if doc.Capture != nil {
		s.text(fmt.Sprintf("Source: %s | status: %s | captured packets: %d", doc.Capture.Source, doc.Capture.Status, doc.Capture.Packets), "normal")
		if doc.Capture.Stats == nil {
			s.text("Capture statistics unavailable: "+doc.Capture.StatsError, "muted")
		} else {
			s.text(fmt.Sprintf("libpcap received: %d | dropped: %d | interface dropped: %d", doc.Capture.Stats.Received, doc.Capture.Stats.Dropped, doc.Capture.Stats.InterfaceDropped), "normal")
			if doc.Capture.StatsNote != "" {
				s.text(doc.Capture.StatsNote, "muted")
			}
		}
		if doc.Capture.CaptureError != "" {
			s.text("Capture error: "+doc.Capture.CaptureError, "warning")
		}
	} else {
		s.text("Capture quality unavailable in this report.", "muted")
	}
	role := selectedRole(doc.CaptureMode)
	server := doc.CaptureMode.Mode == discovery.CaptureServer
	if doc.CaptureMode.Mode != "" {
		s.text(fmt.Sprintf("Capture mode: %s (%s)", doc.CaptureMode.Mode, doc.CaptureMode.Selection), "normal")
	}
	if doc.CaptureMode.Note != "" {
		s.text("Note: "+doc.CaptureMode.Note, "muted")
	}
	addresses, packets := "ARP addresses", "Forwarded packets"
	if server {
		addresses, packets = "addresses", "Remote client packets"
	}
	s.text(fmt.Sprintf("%s MAC: %s (%s) | %s: %s", role, doc.UpstreamMAC, doc.Selection, addresses, strings.Join(doc.UpstreamIPs, ", ")), "normal")
	if server {
		s.text(fmt.Sprintf("Gateway to the capture host: %s | local client packets skipped: %d",
			doc.CaptureMode.GatewayMAC, doc.CaptureMode.LocalClientPackets), "normal")
	}
	s.text(fmt.Sprintf("%s: %d | TTL not estimated: %d | without previous-hop MAC: %d",
		packets, doc.ForwardedPackets, doc.UnknownTTL, doc.UnknownPreviousHopPackets), "normal")
	s.text(fmt.Sprintf("Overall observed range: %s | %d distinct source IP addresses",
		doc.Summary.Overall.Prefix, doc.Summary.Overall.DistinctAddresses), "normal")
	s.text("Lines represent address containment, not network links or packet paths.", "muted")
	s.text("Depth is the estimated prior hops of a network's shallowest sources; each TTL step is one logical gateway.", "muted")
	s.text("Traffic without a previous-hop MAC or an estimated TTL is not placed in a hierarchy.", "muted")
	s.text("The previous Ethernet sender may be a host, bridge or router; it is not automatically a TTL hop.", "muted")
	s.space(15)
	s.text("SUBNET HIERARCHY TOWARD "+strings.ToUpper(role), "heading")
	s.text("Ranges sit above the depth they lead to; subnets and hosts sit on their depth. Hover a node for its evidence.", "muted")
	s.text("Blue: range | yellow: subnet | dashed: host | NAT?: possible NAT gateway | Dn: depth n | +n small: embedded /30-or-finer networks", "muted")
	for _, hop := range doc.PreviousHops {
		if len(hop.Hierarchy) > 0 {
			s.space(16)
			s.hierarchyTree(role, doc.UpstreamMAC, hop.MAC, hop.Hierarchy)
		}
	}
	s.space(8)
	s.text("Networks are posited from observed addresses, not verified subnet boundaries or topology.", "muted")
	s.text("Possible NAT gateways are unconfirmed leads; their absence does not prove NAT is absent.", "muted")
	height := s.y + 24
	width := 1200
	if s.width > width {
		width = s.width
	}
	var svg bytes.Buffer
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="title desc">`+"\n", width, height, width, height)
	svg.WriteString("<title id=\"title\">Goatherd logical subnet hierarchy</title>\n<desc id=\"desc\">The posited subnet hierarchy as a tree by estimated depth, with NAT leads; not verified topology.</desc>\n")
	svg.WriteString(`<style>text{font-family:monospace;font-size:14px;fill:#dce7f3}.title{font-size:25px;font-weight:bold;fill:#fff}.subtitle,.muted{fill:#aebfd0}.heading{font-weight:bold;fill:#79c9e8}.warning{fill:#ffd17a;font-weight:bold}.small{font-size:12px;fill:#aebfd0}.tree-prefix{font-size:13px;font-weight:bold;fill:#fff}</style>` + "\n")
	svg.WriteString(`<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#79c9e8"/></marker></defs>` + "\n")
	fmt.Fprintf(&svg, `<rect width="%d" height="%d" fill="#101c2a"/>`+"\n", width, height)
	svg.Write(body.Bytes())
	svg.WriteString("</svg>\n")
	n, err := w.Write(svg.Bytes())
	if err != nil {
		return err
	}
	if n != svg.Len() {
		return io.ErrShortWrite
	}
	return nil
}

// validateHierarchy checks that each node is a masked IPv4 prefix contained
// in its parent, with consistent kind, depth and weight evidence.
func validateHierarchy(nodes []discovery.HierarchyNode, parent *netip.Prefix) error {
	for _, node := range nodes {
		prefix, err := netip.ParsePrefix(node.Prefix)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() ||
			(parent != nil && (prefix.Bits() <= parent.Bits() || !parent.Contains(prefix.Addr()))) {
			return fmt.Errorf("invalid hierarchy node %q", node.Prefix)
		}
		if len(node.Depths) == 0 || node.Depths[0].Hops != node.Depth || node.DistinctSources < 1 ||
			(node.Weight != nil && (*node.Weight < 0 || *node.Weight > 1)) {
			return fmt.Errorf("invalid evidence for hierarchy node %s", node.Prefix)
		}
		for i, depth := range node.Depths {
			if depth.Sources < 1 || (i > 0 && node.Depths[i-1].Hops >= depth.Hops) {
				return fmt.Errorf("invalid depth evidence for hierarchy node %s", node.Prefix)
			}
		}
		for _, item := range node.Embedded {
			child, err := netip.ParsePrefix(item.Prefix)
			if err != nil || !child.Addr().Is4() || child != child.Masked() || child.Bits() < 30 ||
				!prefix.Contains(child.Addr()) || item.Hops <= node.Depth || item.Sources < 1 {
				return fmt.Errorf("invalid embedded network %q for hierarchy node %s", item.Prefix, node.Prefix)
			}
		}
		for _, lead := range node.NATLeads {
			addr, err := netip.ParseAddr(lead.Address)
			if err != nil || !addr.Is4() || !prefix.Contains(addr) || len(lead.Depths) == 0 || len(lead.InitialTTLs) == 0 ||
				(len(lead.Depths) < 2 && len(lead.InitialTTLs) < 2) {
				return fmt.Errorf("invalid NAT lead %q for hierarchy node %s", lead.Address, node.Prefix)
			}
		}
		switch node.Kind {
		case discovery.HierarchyRange:
			if len(node.Depths) < 2 {
				return fmt.Errorf("hierarchy range %s has a single depth", node.Prefix)
			}
		case discovery.HierarchySubnet, discovery.HierarchyHost:
			if len(node.Children) != 0 {
				return fmt.Errorf("hierarchy %s %s has children", node.Kind, node.Prefix)
			}
		default:
			return fmt.Errorf("unknown hierarchy kind %q for %s", node.Kind, node.Prefix)
		}
		if err := validateHierarchy(node.Children, &prefix); err != nil {
			return err
		}
	}
	return nil
}

// Tree layout: one column per leaf, each range centred over its children.
// Subnets and hosts sit on their depth's row; a range sits half a row above
// its depth, where the logical gateway leading to that depth is.
const (
	treeColumn = 166 // horizontal space per leaf
	treeNodeW  = 154
	treeNodeH  = 50
	treeRow    = 46 // vertical space per half depth
	treeLeft   = 104
	treeTop    = 132 // upstream and sender above the hierarchy
)

type treeNode struct {
	node     discovery.HierarchyNode
	x        float64 // centre
	row      int     // half-depth row
	children []*treeNode
}

// treeRowOf returns a node's half-depth row: subnets and hosts on their
// depth, ranges above it.
func treeRowOf(node discovery.HierarchyNode) int {
	if node.Kind == discovery.HierarchyRange {
		return 2 * int(node.Depth)
	}
	return 2*int(node.Depth) + 1
}

func placeTree(nodes []discovery.HierarchyNode, next *int) []*treeNode {
	var placed []*treeNode
	for _, node := range nodes {
		item := &treeNode{node: node, row: treeRowOf(node)}
		if len(node.Children) == 0 {
			item.x = float64(*next) * treeColumn
			*next++
		} else {
			item.children = placeTree(node.Children, next)
			item.x = (item.children[0].x + item.children[len(item.children)-1].x) / 2
		}
		placed = append(placed, item)
	}
	return placed
}

func (s *svgLayout) hierarchyTree(role, upstream, sender string, nodes []discovery.HierarchyNode) {
	columns := 0
	roots := placeTree(nodes, &columns)
	minRow, maxRow := roots[0].row, roots[0].row
	depths := map[uint8]bool{}
	var walk func([]*treeNode)
	walk = func(items []*treeNode) {
		for _, item := range items {
			minRow, maxRow = min(minRow, item.row), max(maxRow, item.row)
			if item.node.Kind != discovery.HierarchyRange {
				depths[item.node.Depth] = true
			}
			walk(item.children)
		}
	}
	walk(roots)
	treeWidth := float64(columns-1) * treeColumn
	left := float64(treeLeft) + treeNodeW/2
	if span := float64(1200-treeLeft) - treeNodeW; treeWidth < span {
		left += (span - treeWidth) / 2
	}
	s.width = max(s.width, int(left+treeWidth+treeNodeW/2)+24)
	top := s.y
	xOf := func(item *treeNode) float64 { return left + item.x }
	yOf := func(row int) float64 { return float64(top+treeTop) + float64(row-minRow)*treeRow }

	// Depth axis and guides.
	right := left + treeWidth + treeNodeW/2
	for row := minRow; row <= maxRow; row++ {
		if row%2 == 1 && depths[uint8(row/2)] {
			y := yOf(row) + treeNodeH/2
			fmt.Fprintf(s.body, `<line class="depth-guide" x1="%d" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#2a4055" stroke-dasharray="2 6"/>`+"\n", treeLeft-8, y, right, y)
			s.label(16, int(y)+4, fmt.Sprintf("Depth %d", row/2), "small")
		}
	}
	// Upstream and sender above the roots.
	centre := (xOf(roots[0]) + xOf(roots[len(roots)-1])) / 2
	s.treeBox("tree-upstream-node", centre, float64(top+4), `fill="#f4f8fb" stroke="#79c9e8"`,
		[]string{role, upstream}, role+": "+upstream, "#101c2a")
	s.treeEdge("upstream-scope-edge", centre, float64(top+4+treeNodeH), centre, float64(top+66))
	s.treeBox("hierarchy-root-node", centre, float64(top+66), `fill="#1b3042" stroke="#79c9e8"`,
		[]string{"Previous sender", sender}, "Previous Ethernet sender "+sender+"; it may be a host, bridge, proxy or router.", "")
	for _, root := range roots {
		s.treeEdge("hierarchy-edge", centre, float64(top+66+treeNodeH), xOf(root), yOf(root.row))
	}
	var draw func([]*treeNode)
	draw = func(items []*treeNode) {
		for _, item := range items {
			x, y := xOf(item), yOf(item.row)
			for _, child := range item.children {
				s.treeEdge("hierarchy-edge", x, y+treeNodeH, xOf(child), yOf(child.row))
			}
			s.treeNodeBox(item.node, x, y)
			draw(item.children)
		}
	}
	draw(roots)
	s.y = int(yOf(maxRow)) + treeNodeH + 12
}

// treeEdge joins a parent's bottom to a child's top with an orthogonal elbow.
func (s *svgLayout) treeEdge(class string, x1, y1, x2, y2 float64) {
	mid := y1 + (y2-y1)/2
	fmt.Fprintf(s.body, `<path class="%s" d="M %.1f %.1f V %.1f H %.1f V %.1f" fill="none" stroke="#79c9e8" stroke-width="1.5"/>`+"\n",
		class, x1, y1, mid, x2, y2)
}

func (s *svgLayout) treeBox(class string, cx, y float64, style string, lines []string, title, colour string) {
	fmt.Fprintf(s.body, `<g class="%s-group"><title>`, class)
	_ = xml.EscapeText(s.body, []byte(title))
	fmt.Fprintf(s.body, `</title><rect class="%s" x="%.1f" y="%.1f" width="%d" height="%d" rx="6" %s/>`+"\n",
		class, cx-treeNodeW/2, y, treeNodeW, treeNodeH, style)
	fill := ""
	if colour != "" {
		fill = fmt.Sprintf(` style="fill:%s"`, colour)
	}
	for i, line := range lines {
		fmt.Fprintf(s.body, `<text class="small" text-anchor="middle" x="%.1f" y="%.1f"%s>`, cx, y+19+float64(i)*17, fill)
		_ = xml.EscapeText(s.body, []byte(line))
		s.body.WriteString("</text>\n")
	}
	s.body.WriteString("</g>\n")
}

func (s *svgLayout) treeNodeBox(node discovery.HierarchyNode, cx, y float64) {
	style := `fill="#2a3a2a" stroke="#ffd17a"`
	switch node.Kind {
	case discovery.HierarchyRange:
		style = `fill="#1b3042" stroke="#79c9e8"`
	case discovery.HierarchyHost:
		style = `fill="#2a3a2a" stroke="#ffd17a" stroke-dasharray="4 3"`
	}
	if len(node.NATLeads) > 0 {
		style += ` stroke-width="3"`
	}
	detail := fmt.Sprintf("%s D%d %d src", node.Kind, node.Depth, node.DistinctSources)
	if len(node.NATLeads) > 0 {
		detail += " NAT?"
	}
	if len(node.Embedded) > 0 {
		detail += fmt.Sprintf(" +%d small", len(node.Embedded))
	}
	fmt.Fprintf(s.body, `<g class="hierarchy-node" data-prefix="%s" data-kind="%s" data-row="%d" data-x="%.1f"><title>`,
		node.Prefix, node.Kind, treeRowOf(node), cx)
	_ = xml.EscapeText(s.body, []byte(hierarchyLabel(node)))
	fmt.Fprintf(s.body, `</title><rect class="hierarchy-%s-node" x="%.1f" y="%.1f" width="%d" height="%d" rx="6" %s/>`+"\n",
		node.Kind, cx-treeNodeW/2, y, treeNodeW, treeNodeH, style)
	for i, line := range []string{node.Prefix, detail} {
		class := "small"
		if i == 0 {
			class = "tree-prefix"
		}
		fmt.Fprintf(s.body, `<text class="%s" text-anchor="middle" x="%.1f" y="%.1f">`, class, cx, y+20+float64(i)*18)
		_ = xml.EscapeText(s.body, []byte(line))
		s.body.WriteString("</text>\n")
	}
	s.body.WriteString("</g>\n")
}

func validateSVGCandidate(candidate CandidateSubnet) error {
	ip, _, err := net.ParseCIDR(candidate.Prefix)
	if err != nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 candidate prefix %q", candidate.Prefix)
	}
	return nil
}

type svgLayout struct {
	body  *bytes.Buffer
	y     int
	width int // widest content drawn, when wider than the default canvas
}

func (s *svgLayout) space(n int) { s.y += n }

func (s *svgLayout) text(value, class string) {
	// Monospace text is wrapped to fit the fixed canvas, including long file paths.
	runes := []rune(value)
	for len(runes) > 0 {
		n := len(runes)
		if n > 110 {
			n = 110
			for i := n; i > 50; i-- {
				if runes[i] == ' ' {
					n = i
					break
				}
			}
		}
		fmt.Fprintf(s.body, `<text x="36" y="%d" class="%s">`, s.y, class)
		_ = xml.EscapeText(s.body, []byte(string(runes[:n])))
		s.body.WriteString("</text>\n")
		s.y += 21
		runes = runes[n:]
		if len(runes) > 0 && runes[0] == ' ' {
			runes = runes[1:]
		}
	}
}

func (s *svgLayout) label(x, y int, value, class string) {
	fmt.Fprintf(s.body, `<text x="%d" y="%d" class="%s">`, x, y, class)
	_ = xml.EscapeText(s.body, []byte(value))
	s.body.WriteString("</text>\n")
}
