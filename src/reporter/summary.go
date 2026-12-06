package reporter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/quality"
)

type CandidateSubnet struct {
	Hops              *uint8 `json:"estimated_prior_hops,omitempty"`
	Prefix            string `json:"candidate_prefix"`
	Packets           uint64 `json:"packets"`
	DistinctAddresses int    `json:"distinct_source_addresses"`
}

type PreviousHopSummary struct {
	MAC             string                    `json:"mac"`
	ARPAddressCount int                       `json:"arp_address_count"`
	Overall         CandidateSubnet           `json:"overall"`
	TowardUpstream  *CandidateSubnet          `json:"toward_selected_upstream,omitempty"`
	HopLayers       []CandidateSubnet         `json:"toward_upstream_hop_layers,omitempty"`
	Hierarchy       []discovery.HierarchyNode `json:"subnet_hierarchy,omitempty"`
}

type Summary struct {
	Capture                   *quality.Snapshot           `json:"capture,omitempty"`
	CaptureMode               discovery.CaptureModeReport `json:"capture_mode"`
	UpstreamMAC               string                      `json:"upstream_mac"`
	UpstreamIPs               []string                    `json:"upstream_arp_ips"`
	Selection                 string                      `json:"selection"`
	Candidates                []discovery.Candidate       `json:"upstream_candidates"`
	ForwardedPackets          uint64                      `json:"forwarded_packets"`
	UnknownTTL                uint64                      `json:"unknown_ttl_packets"`
	Overall                   CandidateSubnet             `json:"overall"`
	Layers                    []CandidateSubnet           `json:"hop_layers"`
	PreviousHops              []PreviousHopSummary        `json:"previous_hops,omitempty"`
	UnknownPreviousHopPackets uint64                      `json:"unknown_previous_hop_packets"`
}

func summarizeLayer(layer discovery.Layer) CandidateSubnet {
	return CandidateSubnet{Hops: layer.Hops, Prefix: layer.Prefix, Packets: layer.Packets,
		DistinctAddresses: layer.DistinctAddresses}
}

func Summarize(report discovery.Report) Summary {
	result := Summary{Capture: report.Capture, CaptureMode: report.CaptureMode, UpstreamMAC: report.UpstreamMAC, UpstreamIPs: report.UpstreamIPs,
		Selection: report.Selection, Candidates: report.Candidates, ForwardedPackets: report.ForwardedPackets,
		UnknownTTL: report.UnknownTTL, UnknownPreviousHopPackets: report.UnknownPreviousHopPackets,
		Overall: summarizeLayer(report.Overall), Layers: make([]CandidateSubnet, 0, len(report.Layers))}
	for _, layer := range report.Layers {
		result.Layers = append(result.Layers, summarizeLayer(layer))
	}
	for _, hop := range report.PreviousHops {
		entry := PreviousHopSummary{MAC: hop.MAC, ARPAddressCount: len(hop.ARPAddresses),
			Overall: summarizeLayer(hop.Overall), Hierarchy: hop.Hierarchy}
		if hop.TowardUpstream != nil {
			layer := summarizeLayer(*hop.TowardUpstream)
			entry.TowardUpstream = &layer
			for _, layer := range hop.HopLayers {
				entry.HopLayers = append(entry.HopLayers, summarizeLayer(layer))
			}
		}
		result.PreviousHops = append(result.PreviousHops, entry)
	}
	return result
}

// WriteSummary writes the operator-facing report without diagnostic bit tables.
func WriteSummary(w io.Writer, format string, report discovery.Report) error {
	summary := Summarize(report)
	if format == "text" {
		out := bufio.NewWriter(w)
		if summary.Capture != nil {
			writeQuality(out, *summary.Capture)
		}
		writeCaptureMode(out, summary.CaptureMode)
		if summary.CaptureMode.Mode == discovery.CaptureServer {
			fmt.Fprintf(out, "Capture host: %s (%s); addresses: %s\n", summary.UpstreamMAC, summary.Selection, strings.Join(summary.UpstreamIPs, ", "))
			fmt.Fprintf(out, "Remote client packets: %d; unestimated TTL packets: %d\n", summary.ForwardedPackets, summary.UnknownTTL)
		} else {
			fmt.Fprintf(out, "Upstream: %s (%s); ARP addresses: %s\n", summary.UpstreamMAC, summary.Selection, strings.Join(summary.UpstreamIPs, ", "))
			fmt.Fprintf(out, "Forwarded packets: %d; unestimated TTL packets: %d\n", summary.ForwardedPackets, summary.UnknownTTL)
		}
		fmt.Fprintln(out, "Candidate prefixes are observed-address groupings, not verified subnet boundaries.")
		fmt.Fprintln(out, "Possible NAT gateways are addresses seen at several estimated depths or initial TTLs, not confirmations.")
		fmt.Fprintf(out, "Overall: %s (%d distinct source IP addresses; %d packets)\n", summary.Overall.Prefix, summary.Overall.DistinctAddresses, summary.Overall.Packets)
		for _, layer := range summary.Layers {
			depth := "unknown"
			if layer.Hops != nil {
				depth = fmt.Sprint(*layer.Hops)
			}
			fmt.Fprintf(out, "Estimated prior hops %s: %s (%d distinct source IP addresses; %d packets)\n", depth, layer.Prefix, layer.DistinctAddresses, layer.Packets)
		}
		for _, hop := range summary.PreviousHops {
			fmt.Fprintf(out, "Previous Ethernet hop %s (may be a host): %s (%d distinct source IP addresses; %d packets)\n", hop.MAC, hop.Overall.Prefix, hop.Overall.DistinctAddresses, hop.Overall.Packets)
			if len(hop.Hierarchy) > 0 {
				fmt.Fprintln(out, "  Subnet hierarchy (depth = estimated prior hops of the shallowest sources; weight = depth separation from sibling):")
				writeHierarchy(out, hop.Hierarchy, "    ")
			}
		}
		return out.Flush()
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	switch format {
	case "json":
		return encoder.Encode(summary)
	case "jsonld":
		context := map[string]interface{}{"@vocab": jsonLDVocabulary, "schema": "https://schema.org/", "goatherd": jsonLDVocabulary, "name": "schema:name"}
		for _, term := range []string{"upstream_arp_ips", "upstream_candidates", "hop_layers", "previous_hops",
			"toward_upstream_hop_layers", "subnet_hierarchy", "children", "depth_evidence",
			"possible_nat_gateways", "assumed_initial_ttls"} {
			context[term] = map[string]string{"@id": "goatherd:" + term, "@container": "@list"}
		}
		return encoder.Encode(struct {
			Context map[string]interface{} `json:"@context"`
			Type    string                 `json:"@type"`
			Name    string                 `json:"name"`
			Summary
		}{Context: context, Type: "schema:Dataset", Name: "Goatherd network discovery report", Summary: summary})
	default:
		return fmt.Errorf("unsupported report format %q", format)
	}
}

// selectedRole names the selected MAC: the upstream gateway on a span link,
// or the capture host in server mode.
func selectedRole(mode discovery.CaptureModeReport) string {
	if mode.Mode == discovery.CaptureServer {
		return "Capture host"
	}
	return "Selected upstream"
}

// writeCaptureMode states the capture mode and, in server mode, the gateway
// and skipped local clients.
func writeCaptureMode(out io.Writer, mode discovery.CaptureModeReport) {
	if mode.Mode == "" {
		return
	}
	fmt.Fprintf(out, "Capture mode: %s (%s)\n", mode.Mode, mode.Selection)
	if mode.Mode == discovery.CaptureServer {
		fmt.Fprintf(out, "Gateway to the capture host: %s; local client packets skipped: %d\n", mode.GatewayMAC, mode.LocalClientPackets)
	}
	if mode.Note != "" {
		fmt.Fprintf(out, "Note: %s\n", mode.Note)
	}
}

func writeHierarchy(out io.Writer, nodes []discovery.HierarchyNode, indent string) {
	for _, node := range nodes {
		fmt.Fprintf(out, "%s%s\n", indent, hierarchyLabel(node))
		writeHierarchy(out, node.Children, indent+"  ")
	}
}

// hierarchyLabel describes one node for text and SVG output.
func hierarchyLabel(node discovery.HierarchyNode) string {
	weight := "n/a"
	if node.Weight != nil {
		weight = fmt.Sprintf("%.2f", *node.Weight)
	}
	depths := make([]string, 0, len(node.Depths))
	for _, depth := range node.Depths {
		depths = append(depths, fmt.Sprintf("%d:%d", depth.Hops, depth.Sources))
	}
	contradicted := ""
	if node.Contradicted {
		contradicted = "; boundary source observed"
	}
	return fmt.Sprintf("%s %s, depth %d, weight %s, %d distinct source IP addresses (hops:sources %s)%s%s%s",
		node.Prefix, node.Kind, node.Depth, weight, node.DistinctSources, strings.Join(depths, " "), contradicted,
		natLeadText(node.NATLeads), embeddedText(node.Embedded))
}

// embeddedText lists deeper /30-or-finer groups that did not split the subnet.
func embeddedText(embedded []discovery.HierarchyEmbedded) string {
	var parts []string
	for _, item := range embedded {
		parts = append(parts, fmt.Sprintf("%s (hops %d)", item.Prefix, item.Hops))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; embedded small networks " + strings.Join(parts, ", ")
}

// natLeadText describes addresses seen at several depths or initial TTLs.
func natLeadText(leads []discovery.HierarchyNATLead) string {
	var parts []string
	for _, lead := range leads {
		parts = append(parts, fmt.Sprintf("%s (hops %s; initial TTLs %s)", lead.Address, joinUint8(lead.Depths), joinUint8(lead.InitialTTLs)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; possible NAT gateway " + strings.Join(parts, ", ")
}

func joinUint8(values []uint8) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, fmt.Sprint(value))
	}
	return strings.Join(parts, ",")
}
