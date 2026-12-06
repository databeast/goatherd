package reporter

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/databeast/goatherd/internal/discovery"
)

// WriteText writes the evidence and candidate prefixes in a human-readable form.
func WriteText(w io.Writer, report discovery.Report) error {
	out := bufio.NewWriter(w)
	if report.Capture != nil {
		writeQuality(out, *report.Capture)
	}
	writeCaptureMode(out, report.CaptureMode)
	role, addresses, packets := "Upstream", "ARP addresses", "Forwarded packets"
	if report.CaptureMode.Mode == discovery.CaptureServer {
		role, addresses, packets = "Capture host", "Addresses", "Remote client packets"
	}
	fmt.Fprintf(out, "%s: %s (%s)\n", role, report.UpstreamMAC, report.Selection)
	if len(report.UpstreamIPs) == 0 {
		fmt.Fprintf(out, "%s: none observed\n", addresses)
	} else {
		fmt.Fprintf(out, "%s: %s\n", addresses, strings.Join(report.UpstreamIPs, ", "))
	}
	fmt.Fprintf(out, "%s: %d\nUnestimated TTL packets: %d\n", packets, report.ForwardedPackets, report.UnknownTTL)
	if len(report.Candidates) > 0 {
		fmt.Fprintln(out, "\nUpstream candidates (outbound TCP SYN packets):")
		for _, candidate := range report.Candidates {
			arp := "no ARP"
			if candidate.ARP {
				arp = "ARP advertised"
			}
			fmt.Fprintf(out, "  %s: %d (%s)\n", candidate.MAC, candidate.SYNPackets, arp)
		}
	}
	fmt.Fprintln(out, "\nPrefixes are candidates based on observed addresses, not verified routes.")
	writePreviousHops(out, report.PreviousHops, report.UnknownPreviousHopPackets)
	writeLayer(out, "Overall", report.Overall)
	for _, layer := range report.Layers {
		label := "Hop estimate unavailable"
		if layer.Hops != nil {
			label = fmt.Sprintf("Estimated prior hops: %d", *layer.Hops)
		}
		writeLayer(out, label, layer)
	}
	return out.Flush()
}

func writePreviousHops(out *bufio.Writer, hops []discovery.PreviousHop, unknown uint64) {
	if len(hops) > 0 {
		fmt.Fprintln(out, "\nPrevious Ethernet hops (candidates; may be hosts):")
		for _, hop := range hops {
			fmt.Fprintf(out, "  %s: %s (%d sources; %d packets)", hop.MAC, hop.Overall.Prefix, hop.Overall.DistinctAddresses, hop.Overall.Packets)
			if hop.TowardUpstream != nil {
				fmt.Fprintf(out, "; toward upstream: %s (%d sources; %d packets)", hop.TowardUpstream.Prefix, hop.TowardUpstream.DistinctAddresses, hop.TowardUpstream.Packets)
			}
			fmt.Fprintln(out)
		}
	}
	if unknown > 0 {
		fmt.Fprintf(out, "Packets without previous-hop attribution: %d\n", unknown)
	}
}

func writeLayer(out *bufio.Writer, label string, layer discovery.Layer) {
	fmt.Fprintf(out, "\n%s\n", label)
	fmt.Fprintf(out, "  Candidate: %s; packets: %d; distinct sources: %d\n", layer.Prefix, layer.Packets, layer.DistinctAddresses)
	fmt.Fprintf(out, "  Reference: %s; XOR variance: %s\n", layer.Reference, layer.VarianceMask)
	fmt.Fprintln(out, "  Prefix tree:")
	writePrefix(out, layer.Topology, "    ")
	fmt.Fprintln(out, "  Bit TTL evidence (bit 0 is most significant):")
	for _, bit := range layer.Bits {
		for _, count := range bit.TTL {
			estimate := "initial unknown, hops unknown"
			if count.Initial != nil && count.Hops != nil {
				estimate = fmt.Sprintf("initial %d, hops %d", *count.Initial, *count.Hops)
			}
			fmt.Fprintf(out, "    bit %d: TTL %d, %s, zero %d, one %d\n",
				bit.Position, count.Observed, estimate, count.Zero, count.One)
		}
	}
}

func writePrefix(out *bufio.Writer, node discovery.PrefixNode, indent string) {
	fmt.Fprintf(out, "%s%s (packets: %d; distinct sources: %d)\n", indent, node.Prefix, node.Packets, node.DistinctAddresses)
	for _, child := range node.Children {
		writePrefix(out, child, indent+"  ")
	}
}
