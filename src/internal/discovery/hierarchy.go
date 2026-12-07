package discovery

import (
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"sort"
)

// within returns distinct-source and packet counts inside a prefix of a
// prefix tree, using subtree totals where possible.
func within(node PrefixNode, target netip.Prefix) (int, uint64) {
	if node.DistinctAddresses == 0 {
		return 0, 0
	}
	p := netip.MustParsePrefix(node.Prefix).Masked()
	if target.Bits() <= p.Bits() && target.Contains(p.Addr()) {
		return node.DistinctAddresses, node.Packets
	}
	if p.Bits() >= target.Bits() || !p.Contains(target.Addr()) {
		return 0, 0
	}
	var sources int
	var packets uint64
	for _, child := range node.Children {
		n, count := within(child, target)
		sources += n
		packets += count
	}
	return sources, packets
}

func observedSourceAddresses(topology PrefixNode) map[uint32]bool {
	observed := make(map[uint32]bool)
	var collect func(PrefixNode)
	collect = func(node PrefixNode) {
		if len(node.Children) == 0 && node.DistinctAddresses == 1 {
			addr := netip.MustParsePrefix(node.Prefix).Addr().As4()
			observed[binary.BigEndian.Uint32(addr[:])] = true
		}
		for _, child := range node.Children {
			collect(child)
		}
	}
	collect(topology)
	return observed
}

// boundarySources reports whether the prefix's network and broadcast
// addresses were observed as sources.
func boundarySources(prefix netip.Prefix, observed map[uint32]bool) (bool, bool) {
	addr := prefix.Masked().Addr().As4()
	start := binary.BigEndian.Uint32(addr[:])
	end := start | ^(uint32(0xffffffff) << uint(32-prefix.Bits()))
	return observed[start], observed[end]
}

// Hierarchy node kinds.
const (
	HierarchyRange  = "range"
	HierarchySubnet = "subnet"
	HierarchyHost   = "host"
)

// HierarchyDepth counts distinct source addresses at one estimated hop depth.
type HierarchyDepth struct {
	Hops    uint8 `json:"estimated_prior_hops"`
	Sources int   `json:"distinct_source_addresses"`
}

// HierarchyNode is one posited logical network. Depth is the estimated prior
// hops of its shallowest sources: each TTL step is one logical gateway. A
// range contains a deeper network; a subnet has sources at a single depth; a
// host is a single source address whose network size has no evidence.
type HierarchyNode struct {
	Prefix          string              `json:"candidate_prefix"`
	Depth           uint8               `json:"depth"`
	Kind            string              `json:"kind"`
	Weight          *float64            `json:"depth_weight,omitempty"`
	Contradicted    bool                `json:"boundary_source_observed"`
	DistinctSources int                 `json:"distinct_source_addresses"`
	Depths          []HierarchyDepth    `json:"depth_evidence"`
	NATLeads        []HierarchyNATLead  `json:"possible_nat_gateways,omitempty"`
	Embedded        []HierarchyEmbedded `json:"embedded_small_networks,omitempty"`
	Children        []HierarchyNode     `json:"children,omitempty"`
}

// HierarchyEmbedded is a deeper source group inside a subnet's address range
// whose observed span is /30 or finer. It does not make the subnet a range.
type HierarchyEmbedded struct {
	Prefix  string `json:"candidate_prefix"`
	Hops    uint8  `json:"estimated_prior_hops"`
	Sources int    `json:"distinct_source_addresses"`
}

// smallNetworkBits is the longest-prefix boundary below which a deeper source
// group is too small to matter: /30 and finer are point-to-point links,
// loopbacks and host routes, not subnets worth a depth of their own.
const smallNetworkBits = 30

// HierarchyNATLead is one source address seen at more than one estimated
// depth or with more than one assumed initial TTL. A gateway translating
// hosts behind it produces this; so can hosts sharing an address otherwise.
type HierarchyNATLead struct {
	Address     string  `json:"address"`
	Depths      []uint8 `json:"estimated_prior_hops"`
	InitialTTLs []uint8 `json:"assumed_initial_ttls"`
	addr        uint32
}

// natLeads collects per-address depth and initial-TTL evidence for one
// previous hop's traffic toward the selected upstream.
func (a *Analyzer) natLeads(previous string, scope captureScope) []HierarchyNATLead {
	type evidence struct{ depths, initials map[uint8]bool }
	addresses := make(map[uint32]*evidence)
	for obs := range a.observations {
		if obs.srcMAC != previous || !a.includes(scope, obs) {
			continue
		}
		initial, hops, ok := estimateTTL(obs.ttl, a.maxHops)
		if !ok {
			continue
		}
		e := addresses[obs.source]
		if e == nil {
			e = &evidence{depths: map[uint8]bool{}, initials: map[uint8]bool{}}
			addresses[obs.source] = e
		}
		e.depths[hops], e.initials[initial] = true, true
	}
	sorted := func(set map[uint8]bool) []uint8 {
		values := make([]uint8, 0, len(set))
		for value := range set {
			values = append(values, value)
		}
		sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
		return values
	}
	var leads []HierarchyNATLead
	for addr, e := range addresses {
		if len(e.depths) > 1 || len(e.initials) > 1 {
			leads = append(leads, HierarchyNATLead{Address: ipString(addr), Depths: sorted(e.depths), InitialTTLs: sorted(e.initials), addr: addr})
		}
	}
	sort.Slice(leads, func(i, j int) bool { return leads[i].addr < leads[j].addr })
	return leads
}

type hierarchyBuilder struct {
	layers   []Layer
	overall  PrefixNode
	observed map[uint32]bool
	nat      []HierarchyNATLead
}

// expand grows a contradicted subnet to the smallest aligned parent whose
// network and broadcast addresses were not observed as sources. A source at
// a boundary rules that CIDR out; it is no evidence of two networks. The
// parent must stay narrower than parentBits and hold no other observed source.
func (b hierarchyBuilder) expand(prefix netip.Prefix, parentBits int) (netip.Prefix, bool) {
	sources, _ := within(b.overall, prefix)
	for bits := prefix.Bits() - 1; bits > parentBits; bits-- {
		candidate := netip.PrefixFrom(prefix.Addr(), bits).Masked()
		if n, _ := within(b.overall, candidate); n != sources {
			return netip.Prefix{}, false
		}
		if network, broadcast := boundarySources(candidate, b.observed); !network && !broadcast {
			return candidate, true
		}
	}
	return netip.Prefix{}, false
}

func prefixContains(prefix netip.Prefix, addr uint32) bool {
	return prefix.Contains(netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}))
}

// BuildHierarchy walks the scope's address trie from the top down and posits
// logical networks from distinct-source hop-depth evidence.
//
// At each trie node, the split bit's zero and one halves are the node's two
// children, so comparing their per-depth distinct-source counts is the per-bit
// TTL evidence conditioned on the node's prefix. Where the shallowest depth
// steps down relative to the enclosing range, the node starts a new range.
// Multi-depth nodes at the enclosing range's depth are transparent groupings.
// A single-depth node is one subnet, found by elimination: a CIDR with an
// observed source at its network or broadcast address is ruled out and the
// next aligned parent is tried; only when every candidate is ruled out is it
// split into its halves. Packet counts are not used.
//
// A NAT lead address counts only at its shallowest depth, the closest
// estimate of the gateway's own position; its deeper depths come from
// translated hosts and would otherwise fake a TTL step in its subnet. Leads
// are reported on the subnet or host containing them.
func BuildHierarchy(scope, overall Layer, layers []Layer, nat []HierarchyNATLead) []HierarchyNode {
	if scope.DistinctAddresses == 0 {
		return nil
	}
	b := hierarchyBuilder{layers: layers, overall: overall.Topology, observed: observedSourceAddresses(overall.Topology), nat: nat}
	return b.walk(scope.Topology, b.depths(scope.Topology), nil, nil, -1)
}

func (b hierarchyBuilder) depths(node PrefixNode) []HierarchyDepth {
	prefix := netip.MustParsePrefix(node.Prefix).Masked()
	counts := make(map[uint8]int)
	for _, layer := range b.layers {
		if layer.Hops == nil {
			continue
		}
		if sources, _ := within(layer.Topology, prefix); sources > 0 {
			counts[*layer.Hops] = sources
		}
	}
	for _, lead := range b.nat {
		if prefixContains(prefix, lead.addr) {
			for _, depth := range lead.Depths[1:] {
				counts[depth]--
			}
		}
	}
	var result []HierarchyDepth
	for hops, sources := range counts {
		if sources > 0 {
			result = append(result, HierarchyDepth{Hops: hops, Sources: sources})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Hops < result[j].Hops })
	return result
}

// addressBounds returns the lowest and highest source address of a prefix
// tree that fall inside target.
func addressBounds(node PrefixNode, target netip.Prefix) (uint32, uint32, bool) {
	if node.DistinctAddresses == 0 {
		return 0, 0, false
	}
	p := netip.MustParsePrefix(node.Prefix).Masked()
	if !p.Overlaps(target) {
		return 0, 0, false
	}
	if len(node.Children) == 0 {
		raw := p.Addr().As4()
		addr := binary.BigEndian.Uint32(raw[:])
		return addr, addr, true
	}
	var lo, hi uint32
	found := false
	for _, child := range node.Children {
		l, h, ok := addressBounds(child, target)
		if !ok {
			continue
		}
		if !found || l < lo {
			lo = l
		}
		if !found || h > hi {
			hi = h
		}
		found = true
	}
	return lo, hi, found
}

func (b hierarchyBuilder) layerTopology(hops uint8) (PrefixNode, bool) {
	for _, layer := range b.layers {
		if layer.Hops != nil && *layer.Hops == hops {
			return layer.Topology, true
		}
	}
	return PrefixNode{}, false
}

// absorbSmall drops deeper depths whose sources in prefix span /30 or finer
// and lie inside the span of the shallowest depth's sources. It returns the
// remaining depths and the absorbed groups.
func (b hierarchyBuilder) absorbSmall(prefix netip.Prefix, depths []HierarchyDepth) ([]HierarchyDepth, []HierarchyEmbedded) {
	if len(depths) < 2 {
		return depths, nil
	}
	shallow, ok := b.layerTopology(depths[0].Hops)
	if !ok {
		return depths, nil
	}
	lo, hi, ok := addressBounds(shallow, prefix)
	if !ok {
		return depths, nil
	}
	// The smallest CIDR containing [lo, hi] has as many bits as they share.
	shallowBits := bits.LeadingZeros32(lo ^ hi)
	inside := func(addr uint32) bool { return addr>>(32-shallowBits) == lo>>(32-shallowBits) }
	kept := []HierarchyDepth{depths[0]}
	var embedded []HierarchyEmbedded
	for _, depth := range depths[1:] {
		topology, ok := b.layerTopology(depth.Hops)
		l, h, found := addressBounds(topology, prefix)
		spanBits := bits.LeadingZeros32(l ^ h)
		if ok && found && spanBits >= smallNetworkBits && inside(l) && inside(h) {
			span := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}), spanBits).Masked()
			embedded = append(embedded, HierarchyEmbedded{Prefix: span.String(), Hops: depth.Hops, Sources: depth.Sources})
			continue
		}
		kept = append(kept, depth)
	}
	return kept, embedded
}

func (b hierarchyBuilder) leadsWithin(prefix netip.Prefix) []HierarchyNATLead {
	var result []HierarchyNATLead
	for _, lead := range b.nat {
		if prefixContains(prefix, lead.addr) {
			result = append(result, lead)
		}
	}
	return result
}

// depthWeight is the total variation distance between two distinct-source
// depth distributions: 0 when the split bit says nothing about depth, 1 when
// the two halves share no depth.
func depthWeight(a, b []HierarchyDepth) *float64 {
	share := func(depths []HierarchyDepth) map[uint8]float64 {
		var total int
		for _, d := range depths {
			total += d.Sources
		}
		result := make(map[uint8]float64, len(depths))
		for _, d := range depths {
			result[d.Hops] = float64(d.Sources) / float64(total)
		}
		return result
	}
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	pa, pb := share(a), share(b)
	// Sum in ascending hop order: map iteration order would make the
	// floating-point result vary between runs.
	hopSet := make(map[uint8]struct{}, len(pa)+len(pb))
	for hops := range pa {
		hopSet[hops] = struct{}{}
	}
	for hops := range pb {
		hopSet[hops] = struct{}{}
	}
	ordered := make([]int, 0, len(hopSet))
	for hops := range hopSet {
		ordered = append(ordered, int(hops))
	}
	sort.Ints(ordered)
	var distance float64
	for _, h := range ordered {
		distance += math.Abs(pa[uint8(h)] - pb[uint8(h)])
	}
	// Rounding can push the sum marginally outside the mathematical range.
	weight := math.Min(1, math.Max(0, distance/2))
	return &weight
}

func (b hierarchyBuilder) walk(node PrefixNode, depths, sibling []HierarchyDepth, enclosing *uint8, parentBits int) []HierarchyNode {
	if len(depths) == 0 {
		return nil
	}
	prefix := netip.MustParsePrefix(node.Prefix).Masked()
	network, broadcast := boundarySources(prefix, b.observed)
	item := HierarchyNode{
		Prefix: prefix.String(), Depth: depths[0].Hops, Weight: depthWeight(depths, sibling),
		Contradicted: network || broadcast, DistinctSources: node.DistinctAddresses, Depths: depths,
	}
	if len(node.Children) > 0 {
		// Deeper groups of /30 or finer inside this range are not a TTL step.
		kept, embedded := depths, []HierarchyEmbedded(nil)
		if len(depths) > 1 {
			kept, embedded = b.absorbSmall(prefix, depths)
		}
		if len(kept) == 1 {
			subnet, ok := prefix, !item.Contradicted
			if !ok {
				subnet, ok = b.expand(prefix, parentBits)
			}
			if ok {
				item.Prefix, item.Contradicted = subnet.String(), false
				item.Kind, item.Depths, item.Embedded, item.NATLeads = HierarchySubnet, kept, embedded, b.leadsWithin(prefix)
				return []HierarchyNode{item}
			}
			if len(depths) == 1 {
				// Every candidate CIDR is ruled out: these are separate networks.
				return b.children(node, enclosing, prefix.Bits())
			}
		}
	}
	switch {
	case len(node.Children) == 0:
		// A /32's own address is its network and broadcast address.
		item.Kind, item.Contradicted, item.NATLeads = HierarchyHost, false, b.leadsWithin(prefix)
		return []HierarchyNode{item}
	case enclosing != nil && item.Depth == *enclosing:
		return b.children(node, enclosing, prefix.Bits())
	}
	item.Kind = HierarchyRange
	item.Children = b.children(node, &item.Depth, prefix.Bits())
	return []HierarchyNode{item}
}

func (b hierarchyBuilder) children(node PrefixNode, enclosing *uint8, parentBits int) []HierarchyNode {
	depths := make([][]HierarchyDepth, len(node.Children))
	for i, child := range node.Children {
		depths[i] = b.depths(child)
	}
	var result []HierarchyNode
	for i, child := range node.Children {
		var sibling []HierarchyDepth
		if len(node.Children) == 2 {
			sibling = depths[1-i]
		}
		result = append(result, b.walk(child, depths[i], sibling, enclosing, parentBits)...)
	}
	return result
}
