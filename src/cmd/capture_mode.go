package cmd

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/databeast/goatherd/internal/discovery"
	"github.com/spf13/cobra"
)

func addCaptureModeFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("server", false, "the capture was taken on a server that only sees its own clients (default: detect)")
	cmd.Flags().Bool("span", false, "the capture was taken on a span link toward an upstream gateway (default: detect)")
	cmd.Flags().StringSlice("local-subnet", nil, "server mode: an IPv4 subnet of the capture host's own segment whose clients are not analyzed (repeatable)")
	cmd.MarkFlagsMutuallyExclusive("server", "span")
}

// reportOptions reads the capture mode flags. Neither --server nor --span
// leaves the mode to detection.
func reportOptions(cmd *cobra.Command) (discovery.ReportOptions, error) {
	var options discovery.ReportOptions
	server, err := cmd.Flags().GetBool("server")
	if err != nil {
		return options, err
	}
	span, err := cmd.Flags().GetBool("span")
	if err != nil {
		return options, err
	}
	switch {
	case server:
		options.Mode = discovery.CaptureServer
	case span:
		options.Mode = discovery.CaptureSpan
	}
	subnets, err := cmd.Flags().GetStringSlice("local-subnet")
	if err != nil {
		return options, err
	}
	if len(subnets) > 0 && span {
		return options, fmt.Errorf("--local-subnet applies only to server captures")
	}
	for _, text := range subnets {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || !prefix.Addr().Is4() {
			return options, fmt.Errorf("invalid IPv4 local subnet %q", text)
		}
		options.LocalSubnets = append(options.LocalSubnets, prefix.Masked())
	}
	return options, nil
}

// parseUpstreamMAC validates --upstream-mac: a 6-byte Ethernet address that
// is neither multicast nor all zeros.
func parseUpstreamMAC(text string) (net.HardwareAddr, error) {
	mac, err := net.ParseMAC(text)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return nil, fmt.Errorf("invalid unicast Ethernet upstream MAC %q", text)
	}
	return mac, nil
}
