package synthetic

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/databeast/goatherd/internal/discovery"
)

// HierarchyDepthResult scores one depth. A configured prefix's
// depth is the shallowest actual depth of its observed sources.
type HierarchyDepthResult struct {
	Depth            uint8 `json:"depth"`
	Configured       int   `json:"configured_prefixes_with_observed_sources"`
	SourceSetMatches int   `json:"source_set_matches"`
	ExactMatches     int   `json:"exact_prefix_matches"`
}

// HierarchyEvaluation compares the posited hierarchy with configured subnets
// and routes. A source-set match is a node at the same depth containing
// exactly the prefix's observed sources; its CIDR may be narrower than the
// configured prefix, because only observed addresses are evidence.
//
// Every node that matches no configured prefix is either a merged-sibling
// node, holding exactly the sources of two or more sibling configured
// prefixes (same-depth networks the model cannot separate: a loss, not a
// claim of something absent), or a false positive.
type HierarchyEvaluation struct {
	Nodes                  int                    `json:"nodes"`
	MergedSiblings         int                    `json:"merged_sibling_nodes"`
	FalsePositives         int                    `json:"false_positive_nodes"`
	NATLeads               int                    `json:"nat_lead_addresses"`
	TranslatedNATLeads     int                    `json:"nat_lead_addresses_with_translated_sources"`
	Depths                 []HierarchyDepthResult `json:"depths"`
	DepthsRecoveredFromTop int                    `json:"contiguous_depths_fully_recovered_from_top"`
}

// sourceSpan is a half-open run [first, last) of the sorted observed source
// addresses. Addresses inside a prefix are always one contiguous run, so the
// run identifies the exact set of sources.
type sourceSpan struct{ first, last int }

func (s sourceSpan) size() int { return s.last - s.first }

func (s sourceSpan) within(outer sourceSpan) bool {
	return s.first >= outer.first && s.last <= outer.last
}

func evaluateHierarchy(truth Truth, report discovery.Report) (HierarchyEvaluation, error) {
	var result HierarchyEvaluation
	type observed struct {
		addr  netip.Addr
		depth uint8
	}
	var sources []observed
	configured := map[netip.Prefix]bool{}
	translated := map[string]bool{}
	for _, source := range truth.Sources {
		if source.Translated && source.Packets > 0 {
			translated[source.ObservedAddress] = true
		}
		subnet, err := netip.ParsePrefix(source.Subnet)
		if err != nil || !subnet.Addr().Is4() {
			return result, fmt.Errorf("invalid configured subnet %q", source.Subnet)
		}
		configured[subnet.Masked()] = true
		if source.Packets <= 0 {
			continue
		}
		addr, err := netip.ParseAddr(source.ObservedAddress)
		if err != nil || !addr.Is4() || len(source.Path) < 2 {
			return result, fmt.Errorf("invalid observed source %q", source.Host)
		}
		sources = append(sources, observed{addr, uint8(len(source.Path) - 2)})
	}
	for _, route := range truth.Routes {
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is4() {
			return result, fmt.Errorf("invalid configured route %q", route.Prefix)
		}
		configured[prefix.Masked()] = true
	}
	unique := map[netip.Addr]bool{}
	for _, source := range sources {
		unique[source.addr] = true
	}
	sorted := make([]netip.Addr, 0, len(unique))
	for addr := range unique {
		sorted = append(sorted, addr)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Less(sorted[j]) })
	spanOf := func(prefix netip.Prefix) sourceSpan {
		first := sort.Search(len(sorted), func(i int) bool { return !sorted[i].Less(prefix.Addr()) })
		last := first
		for last < len(sorted) && prefix.Contains(sorted[last]) {
			last++
		}
		return sourceSpan{first, last}
	}
	type depthKey struct {
		depth uint8
		span  sourceSpan
	}
	type prefixKey struct {
		depth  uint8
		prefix netip.Prefix
	}
	nodeKeys := map[depthKey]bool{}
	nodePrefixes := map[prefixKey]bool{}
	var nodeSpans []sourceSpan
	var visit func([]discovery.HierarchyNode)
	visit = func(nodes []discovery.HierarchyNode) {
		for _, node := range nodes {
			result.Nodes++
			prefix := netip.MustParsePrefix(node.Prefix).Masked()
			span := spanOf(prefix)
			nodeKeys[depthKey{node.Depth, span}] = true
			nodePrefixes[prefixKey{node.Depth, prefix}] = true
			nodeSpans = append(nodeSpans, span)
			for _, lead := range node.NATLeads {
				result.NATLeads++
				if translated[lead.Address] {
					result.TranslatedNATLeads++
				}
			}
			visit(node.Children)
		}
	}
	for _, hop := range report.PreviousHops {
		visit(hop.Hierarchy)
	}
	// A configured prefix's parent is the smallest configured prefix that
	// strictly contains it; prefixes with the same parent are siblings.
	all := make([]netip.Prefix, 0, len(configured))
	for prefix := range configured {
		all = append(all, prefix)
	}
	parentOf := func(child netip.Prefix) netip.Prefix {
		var parent netip.Prefix
		for _, candidate := range all {
			if candidate.Bits() < child.Bits() && candidate.Contains(child.Addr()) &&
				(!parent.IsValid() || candidate.Bits() > parent.Bits()) {
				parent = candidate
			}
		}
		return parent
	}
	type member struct {
		span   sourceSpan
		parent netip.Prefix
	}
	var members []member
	results := map[uint8]*HierarchyDepthResult{}
	configuredSpans := map[sourceSpan]bool{}
	for prefix := range configured {
		var depth uint8
		found := false
		for _, source := range sources {
			if prefix.Contains(source.addr) && (!found || source.depth < depth) {
				depth, found = source.depth, true
			}
		}
		if !found {
			continue
		}
		span := spanOf(prefix)
		configuredSpans[span] = true
		members = append(members, member{span, parentOf(prefix)})
		entry := results[depth]
		if entry == nil {
			entry = &HierarchyDepthResult{Depth: depth}
			results[depth] = entry
		}
		entry.Configured++
		if nodeKeys[depthKey{depth, span}] {
			entry.SourceSetMatches++
		}
		if nodePrefixes[prefixKey{depth, prefix}] {
			entry.ExactMatches++
		}
	}
	// Sibling configured prefixes are disjoint, so their source counts add up.
	mergedSiblings := func(node sourceSpan) bool {
		type group struct{ count, sources int }
		groups := map[netip.Prefix]*group{}
		for _, m := range members {
			if m.span.size() == 0 || !m.span.within(node) {
				continue
			}
			g := groups[m.parent]
			if g == nil {
				g = &group{}
				groups[m.parent] = g
			}
			g.count++
			g.sources += m.span.size()
		}
		for _, g := range groups {
			if g.count >= 2 && g.sources == node.size() {
				return true
			}
		}
		return false
	}
	for _, span := range nodeSpans {
		switch {
		case configuredSpans[span]:
		case mergedSiblings(span):
			result.MergedSiblings++
		default:
			result.FalsePositives++
		}
	}
	for _, entry := range results {
		result.Depths = append(result.Depths, *entry)
	}
	sort.Slice(result.Depths, func(i, j int) bool { return result.Depths[i].Depth < result.Depths[j].Depth })
	for _, depth := range result.Depths {
		if depth.SourceSetMatches != depth.Configured {
			break
		}
		result.DepthsRecoveredFromTop++
	}
	return result, nil
}
