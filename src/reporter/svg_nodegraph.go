package reporter

import (
	"encoding/xml"
	"fmt"
	"math"
	"sort"

	"github.com/databeast/goatherd/internal/discovery"
)

type overviewScope struct {
	label   string
	sources int
	roots   []discovery.HierarchyNode
}

// overviewScopes draws one radial tree per previous hop with a hierarchy.
func overviewScopes(summary Summary) []overviewScope {
	var scopes []overviewScope
	for _, hop := range summary.PreviousHops {
		if len(hop.Hierarchy) == 0 {
			continue
		}
		scope := overviewScope{label: "Ethernet sender " + hop.MAC, roots: hop.Hierarchy}
		for _, root := range hop.Hierarchy {
			scope.sources += root.DistinctSources
		}
		scopes = append(scopes, scope)
	}
	return scopes
}

type overviewPoint struct {
	x, y float64
}

func overviewLineWidth(sources, max int) float64 {
	if max <= 0 {
		return 1
	}
	return 1 + 5*math.Log1p(float64(sources))/math.Log1p(float64(max))
}

// radialNode is a hierarchy node placed on the radial overview: its angle
// spans its leaves, and its ring is its depth row (ranges half a ring inside).
type radialNode struct {
	node     discovery.HierarchyNode
	angle    float64
	row      int
	children []*radialNode
}

func placeRadial(nodes []discovery.HierarchyNode, next *int, leaves int) []*radialNode {
	var placed []*radialNode
	for _, node := range nodes {
		item := &radialNode{node: node, row: treeRowOf(node)}
		if len(node.Children) == 0 {
			item.angle = 2*math.Pi*(float64(*next)+0.5)/float64(leaves) - math.Pi/2
			*next++
		} else {
			item.children = placeRadial(node.Children, next, leaves)
			item.angle = (item.children[0].angle + item.children[len(item.children)-1].angle) / 2
		}
		placed = append(placed, item)
	}
	return placed
}

func countLeaves(nodes []discovery.HierarchyNode) int {
	n := 0
	for _, node := range nodes {
		if len(node.Children) == 0 {
			n++
		} else {
			n += countLeaves(node.Children)
		}
	}
	return n
}

func (s *svgLayout) nodeGraph(summary Summary, scopes []overviewScope) {
	s.text("RADIAL NETWORK OVERVIEW", "heading")
	s.text("The previous sender is at the centre, and branches fan out where networks divide.", "muted")
	s.text("Line width represents distinct source addresses (log scale).", "muted")
	centre := "upstream"
	if summary.CaptureMode.Mode == discovery.CaptureServer {
		centre = "capture host"
	}
	s.text("White: "+centre+" | light blue: previous sender | blue: range | yellow: subnet | hollow: host", "muted")
	if len(scopes) == 0 {
		s.text("No subnet hierarchy available.", "muted")
		return
	}
	var maxSources int
	for _, scope := range scopes {
		maxSources = max(maxSources, scope.sources)
	}
	for _, scope := range scopes {
		s.space(8)
		s.text(scope.label, "heading")
		s.text(fmt.Sprintf("%d distinct source IP addresses | labels are posited networks, not confirmed subnet boundaries", scope.sources), "small")
		leaves := countLeaves(scope.roots)
		next := 0
		roots := placeRadial(scope.roots, &next, leaves)
		maxRow := 0
		var labelled []*radialNode
		var walk func([]*radialNode)
		walk = func(items []*radialNode) {
			for _, item := range items {
				maxRow = max(maxRow, item.row)
				if len(item.children) == 0 {
					labelled = append(labelled, item)
				}
				walk(item.children)
			}
		}
		walk(roots)
		half := (leaves + 1) / 2
		height := math.Max(660, float64(half)*22+80)
		center := overviewPoint{600, float64(s.y) + height/2}
		radius := math.Max(260, height/2-80)
		step := radius / float64(maxRow+1)
		pointOf := func(item *radialNode) overviewPoint {
			r := step * float64(item.row+1)
			return overviewPoint{center.x + r*math.Cos(item.angle), center.y + r*math.Sin(item.angle)}
		}
		var edges func(parent overviewPoint, items []*radialNode)
		edges = func(parent overviewPoint, items []*radialNode) {
			for _, item := range items {
				p := pointOf(item)
				fmt.Fprintf(s.body, `<line class="overview-edge" data-sources="%d" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#79c9e8" stroke-opacity=".7" stroke-width="%.2f"/>`+"\n",
					item.node.DistinctSources, parent.x, parent.y, p.x, p.y, overviewLineWidth(item.node.DistinctSources, maxSources))
				edges(p, item.children)
			}
		}
		edges(center, roots)
		fmt.Fprintf(s.body, `<line class="overview-upstream-edge" data-sources="%d" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#79c9e8" stroke-width="%.2f"/>`+"\n",
			scope.sources, center.x, center.y-30, center.x, center.y, overviewLineWidth(scope.sources, maxSources))
		fmt.Fprintf(s.body, `<circle class="overview-upstream" cx="%.1f" cy="%.1f" r="8" fill="#fff"><title>`, center.x, center.y-30)
		_ = xml.EscapeText(s.body, []byte(selectedRole(summary.CaptureMode)+": "+summary.UpstreamMAC))
		s.body.WriteString("</title></circle>\n")
		fmt.Fprintf(s.body, `<circle class="overview-sender" cx="%.1f" cy="%.1f" r="11" fill="#79c9e8"><title>`, center.x, center.y)
		_ = xml.EscapeText(s.body, []byte(scope.label))
		s.body.WriteString("</title></circle>\n")
		var nodes func([]*radialNode)
		nodes = func(items []*radialNode) {
			for _, item := range items {
				p := pointOf(item)
				fill, stroke, radius := "#ffd17a", "#ffd17a", 6.0
				switch item.node.Kind {
				case discovery.HierarchyRange:
					fill, stroke, radius = "#3d7fb0", "#79c9e8", 7
				case discovery.HierarchyHost:
					fill = "#101c2a"
				}
				fmt.Fprintf(s.body, `<circle class="overview-%s" data-prefix="%s" cx="%.1f" cy="%.1f" r="%.1f" fill="%s" stroke="%s" stroke-width="2"><title>`,
					item.node.Kind, item.node.Prefix, p.x, p.y, radius, fill, stroke)
				_ = xml.EscapeText(s.body, []byte(hierarchyLabel(item.node)))
				s.body.WriteString("</title></circle>\n")
				if item.node.Kind == discovery.HierarchyRange {
					fmt.Fprintf(s.body, `<text class="small" x="%.1f" y="%.1f">`, p.x+10, p.y-8)
					_ = xml.EscapeText(s.body, []byte(item.node.Prefix))
					s.body.WriteString("</text>\n")
				}
				nodes(item.children)
			}
		}
		nodes(roots)
		// Subnet and host labels in side columns with leader lines.
		type label struct {
			item  *radialNode
			point overviewPoint
			ly    float64
		}
		var left, right []*label
		for _, item := range labelled {
			l := &label{item: item, point: pointOf(item)}
			if l.point.x < center.x {
				left = append(left, l)
			} else {
				right = append(right, l)
			}
		}
		for i, side := range [][]*label{left, right} {
			sort.Slice(side, func(a, b int) bool { return side[a].point.y < side[b].point.y })
			labelX, anchor, lineX := 60.0, "start", 250.0
			if i == 1 {
				labelX, anchor, lineX = 1140, "end", 950
			}
			for j, l := range side {
				l.ly = center.y + (float64(j)-float64(len(side)-1)/2)*22
				fmt.Fprintf(s.body, `<path class="overview-label-edge" d="M %.1f %.1f L %.1f %.1f" fill="none" stroke="#718496" stroke-width="1"/>`+"\n",
					l.point.x, l.point.y, lineX, l.ly)
				fmt.Fprintf(s.body, `<text class="small" text-anchor="%s" x="%.1f" y="%.1f">`, anchor, labelX, l.ly+4)
				_ = xml.EscapeText(s.body, []byte(l.item.node.Prefix))
				s.body.WriteString("</text>\n")
			}
		}
		s.y += int(math.Ceil(height))
	}
}
