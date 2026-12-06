package synthetic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"

	"github.com/databeast/goatherd/internal/discovery"
)

type SubnetResult struct {
	Prefix        string `json:"configured_subnet"`
	Hosts         int    `json:"configured_hosts"`
	ObservedHosts int    `json:"observed_hosts"`
	ExactEvidence bool   `json:"exact_overall_evidence_tree_candidate"`
}

type Evaluation struct {
	Scenario                   string              `json:"scenario"`
	Definition                 string              `json:"definition"`
	ConfiguredHosts            int                 `json:"configured_hosts"`
	ObservedHosts              int                 `json:"observed_hosts"`
	SilentHosts                int                 `json:"silent_hosts"`
	ConfiguredSubnets          int                 `json:"configured_subnets"`
	ActiveSubnets              int                 `json:"active_subnets"`
	ExactEvidenceSubnets       int                 `json:"exact_overall_evidence_tree_subnets"`
	EvidenceCandidates         int                 `json:"unique_overall_evidence_tree_candidates"`
	ExactEvidenceCandidates    int                 `json:"evidence_candidates_equal_configured_subnet"`
	HierarchyLeafIPv4Addresses uint64              `json:"hierarchy_leaf_ipv4_addresses"`
	ConfiguredIPv4Addresses    uint64              `json:"configured_subnet_ipv4_addresses"`
	HierarchyOutsideConfigured uint64              `json:"hierarchy_leaf_addresses_outside_configured_subnets"`
	Hierarchy                  HierarchyEvaluation `json:"subnet_hierarchy"`
	Depths                     []DepthResult       `json:"depths"`
	Subnets                    []SubnetResult      `json:"subnets"`
}

type DepthResult struct {
	ActualHops      uint8  `json:"actual_prior_hops"`
	Hosts           int    `json:"observed_hosts"`
	Packets         int    `json:"packets"`
	MatchingPackets uint64 `json:"packets_in_correct_reported_depth"`
}

// Evaluate compares the report with known subnet boundaries, routes and observed addresses.
func Evaluate(truth Truth, report discovery.Report) (Evaluation, error) {
	result := Evaluation{Scenario: truth.Scenario,
		Definition: "Hierarchy results compare posited networks with configured subnets and routes by observed source set and layer. A merged-sibling node holds exactly the sources of two or more sibling configured prefixes; a false positive matches neither a configured prefix nor such a union. Leaf address counts cover hierarchy subnets and hosts, merged. Evidence matches include all nodes, including single-host leaves, in the overall diagnostic prefix tree. Depth counts match ground-truth TTL and actual depth to reported bit counts."}
	var hierarchyErr error
	result.Hierarchy, hierarchyErr = evaluateHierarchy(truth, report)
	if hierarchyErr != nil {
		return result, hierarchyErr
	}
	evidence := map[string]bool{}
	var visit func(discovery.PrefixNode)
	visit = func(node discovery.PrefixNode) {
		evidence[node.Prefix] = true
		for _, child := range node.Children {
			visit(child)
		}
	}
	visit(report.Overall.Topology)
	subnets := map[string]*SubnetResult{}
	depths := map[uint8]*DepthResult{}
	type ttlKey struct {
		depth uint8
		ttl   uint8
	}
	expectedTTL := map[ttlKey]uint64{}
	expectedByMAC := map[string]map[string]uint64{}
	var expectedPackets uint64
	for _, source := range truth.Sources {
		subnet, err := netip.ParsePrefix(source.Subnet)
		if err != nil || !subnet.Addr().Is4() {
			return result, fmt.Errorf("invalid configured subnet %q", source.Subnet)
		}
		entry := subnets[subnet.Masked().String()]
		if entry == nil {
			entry = &SubnetResult{Prefix: subnet.Masked().String(), ExactEvidence: evidence[subnet.Masked().String()]}
			subnets[entry.Prefix] = entry
		}
		entry.Hosts++
		result.ConfiguredHosts++
		if source.Packets < 0 {
			return result, fmt.Errorf("invalid packet count for %q", source.Host)
		}
		if source.Packets == 0 {
			result.SilentHosts++
			continue
		}
		if len(source.Path) < 3 {
			return result, fmt.Errorf("invalid source %q", source.Host)
		}
		addr, err := netip.ParseAddr(source.ObservedAddress)
		if err != nil || !addr.Is4() {
			return result, fmt.Errorf("invalid observed address %q", source.ObservedAddress)
		}
		entry.ObservedHosts++
		result.ObservedHosts++
		mac := source.PreviousMAC
		if mac == "" {
			mac = truth.PreviousMAC
		}
		if expectedByMAC[mac] == nil {
			expectedByMAC[mac] = map[string]uint64{}
		}
		expectedByMAC[mac][addr.String()] += uint64(source.Packets)
		expectedPackets += uint64(source.Packets)
		actual := uint8(len(source.Path) - 2)
		if depths[actual] == nil {
			depths[actual] = &DepthResult{ActualHops: actual}
		}
		depths[actual].Hosts++
		depths[actual].Packets += source.Packets
		expectedTTL[ttlKey{actual, source.ObservedTTL}] += uint64(source.Packets)
	}
	if report.UpstreamMAC != truth.UpstreamMAC || report.ForwardedPackets != expectedPackets {
		return result, fmt.Errorf("capture does not match truth: upstream or forwarded packet count differs")
	}
	actualByMAC := map[string]map[string]uint64{}
	for _, hop := range report.PreviousHops {
		for _, source := range hop.Sources {
			if source.TowardUpstream == 0 {
				continue
			}
			if actualByMAC[hop.MAC] == nil {
				actualByMAC[hop.MAC] = map[string]uint64{}
			}
			actualByMAC[hop.MAC][source.Address] += source.TowardUpstream
		}
	}
	if len(expectedByMAC) != len(actualByMAC) {
		return result, fmt.Errorf("capture does not match truth: previous hops differ")
	}
	for mac, sources := range expectedByMAC {
		if len(sources) != len(actualByMAC[mac]) {
			return result, fmt.Errorf("capture does not match truth: sources for %s differ", mac)
		}
		for address, count := range sources {
			if actualByMAC[mac][address] != count {
				return result, fmt.Errorf("capture does not match truth: packet count for %s behind %s differs", address, mac)
			}
		}
	}
	expectedObservedTTL := map[uint8]uint64{}
	for key, count := range expectedTTL {
		expectedObservedTTL[key.ttl] += count
	}
	actualObservedTTL := map[uint8]uint64{}
	if len(report.Overall.Bits) == 0 {
		return result, fmt.Errorf("capture report has no TTL evidence")
	}
	for _, count := range report.Overall.Bits[0].TTL {
		actualObservedTTL[count.Observed] += count.Zero + count.One
	}
	if len(expectedObservedTTL) != len(actualObservedTTL) {
		return result, fmt.Errorf("capture does not match truth: observed TTLs differ")
	}
	for ttl, count := range expectedObservedTTL {
		if actualObservedTTL[ttl] != count {
			return result, fmt.Errorf("capture does not match truth: TTL %d packet count differs", ttl)
		}
	}
	for _, layer := range report.Layers {
		if layer.Hops == nil || depths[*layer.Hops] == nil || len(layer.Bits) == 0 {
			continue
		}
		for _, count := range layer.Bits[0].TTL {
			expected := expectedTTL[ttlKey{*layer.Hops, count.Observed}]
			reported := count.Zero + count.One
			if reported > expected {
				reported = expected
			}
			depths[*layer.Hops].MatchingPackets += reported
		}
	}
	var keys []string
	for prefix := range subnets {
		keys = append(keys, prefix)
	}
	sort.Strings(keys)
	for _, prefix := range keys {
		item := *subnets[prefix]
		result.ConfiguredSubnets++
		if item.ObservedHosts > 0 {
			result.ActiveSubnets++
		}
		if item.ExactEvidence {
			result.ExactEvidenceSubnets++
		}
		result.Subnets = append(result.Subnets, item)
	}
	result.EvidenceCandidates = len(evidence)
	for candidate := range evidence {
		if subnets[candidate] != nil {
			result.ExactEvidenceCandidates++
		}
	}
	var leafRanges, configuredRanges []addressRange
	var leaves func([]discovery.HierarchyNode)
	leaves = func(nodes []discovery.HierarchyNode) {
		for _, node := range nodes {
			if node.Kind != discovery.HierarchyRange {
				leafRanges = append(leafRanges, prefixRange(netip.MustParsePrefix(node.Prefix)))
			}
			leaves(node.Children)
		}
	}
	for _, hop := range report.PreviousHops {
		leaves(hop.Hierarchy)
	}
	for prefix := range subnets {
		configuredRanges = append(configuredRanges, prefixRange(netip.MustParsePrefix(prefix)))
	}
	leafRanges, configuredRanges = mergeRanges(leafRanges), mergeRanges(configuredRanges)
	for _, r := range leafRanges {
		result.HierarchyLeafIPv4Addresses += r.end - r.start
	}
	for _, r := range configuredRanges {
		result.ConfiguredIPv4Addresses += r.end - r.start
	}
	var intersection uint64
	for _, a := range leafRanges {
		for _, b := range configuredRanges {
			lo, hi := a.start, a.end
			if b.start > lo {
				lo = b.start
			}
			if b.end < hi {
				hi = b.end
			}
			if lo < hi {
				intersection += hi - lo
			}
		}
	}
	result.HierarchyOutsideConfigured = result.HierarchyLeafIPv4Addresses - intersection
	var depthKeys []int
	for key := range depths {
		depthKeys = append(depthKeys, int(key))
	}
	sort.Ints(depthKeys)
	for _, key := range depthKeys {
		result.Depths = append(result.Depths, *depths[uint8(key)])
	}
	return result, nil
}

type addressRange struct{ start, end uint64 }

func prefixRange(prefix netip.Prefix) addressRange {
	addr := prefix.Masked().Addr().As4()
	start := uint64(binary.BigEndian.Uint32(addr[:]))
	return addressRange{start, start + (uint64(1) << uint(32-prefix.Bits()))}
}

func mergeRanges(ranges []addressRange) []addressRange {
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	var merged []addressRange
	for _, r := range ranges {
		if len(merged) == 0 || r.start > merged[len(merged)-1].end {
			merged = append(merged, r)
		} else if r.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = r.end
		}
	}
	return merged
}
