package synthetic_test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

// serverHops covers the deepest server-fixture clients, seven hops away.
const serverHops = 8

func observeScenario(t *testing.T, scenario string, maxHops uint8) (synthetic.Truth, *discovery.Analyzer) {
	t.Helper()
	truth, err := synthetic.Dataset(scenario)
	if err != nil {
		t.Fatal(err)
	}
	var pcap bytes.Buffer
	if err := synthetic.WritePCAP(&pcap, truth); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), scenario+".pcap")
	if err := os.WriteFile(path, pcap.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	analyzer := discovery.New(maxHops)
	if err := collector.Observe(context.Background(), path, "", analyzer); err != nil {
		t.Fatal(err)
	}
	return truth, analyzer
}

// A pcap taken on a server, without ARP or interface identity, is detected
// as a server capture; its local clients are skipped and the hierarchy
// behind its gateway has no false positives.
func TestServerCaptureDetectedFromPCAP(t *testing.T) {
	truth, analyzer := observeScenario(t, "server", serverHops)
	report, err := analyzer.Report(nil)
	if err != nil {
		t.Fatal(err)
	}
	mode := report.CaptureMode
	if mode.Mode != discovery.CaptureServer || mode.Selection != discovery.ModeDetected || mode.Note != "" ||
		!mode.Evidence.Concentrated || !mode.Evidence.Originates || !mode.Evidence.OnEveryFrame {
		t.Fatalf("server capture not detected: %+v", mode)
	}
	if report.UpstreamMAC != truth.UpstreamMAC || report.Selection != "observed" ||
		len(report.UpstreamIPs) != 1 || report.UpstreamIPs[0] != truth.Server.Address {
		t.Fatalf("unexpected capture host: %s %v", report.UpstreamMAC, report.UpstreamIPs)
	}
	var local uint64
	for _, client := range truth.Server.LocalClients {
		local += uint64(client.Packets)
	}
	if mode.GatewayMAC != truth.PreviousMAC || mode.LocalClientPackets != local {
		t.Fatalf("gateway %s, skipped %d local packets; want %s, %d", mode.GatewayMAC, mode.LocalClientPackets, truth.PreviousMAC, local)
	}
	eval, err := synthetic.Evaluate(truth, report)
	if err != nil {
		t.Fatal(err)
	}
	// One gateway fronts both /8 branches, so the two top routers are one more
	// pair of same-depth siblings than on the span fixture.
	if eval.Hierarchy.Nodes != 35 || eval.Hierarchy.MergedSiblings != 6 || eval.Hierarchy.FalsePositives != 0 ||
		eval.Hierarchy.NATLeads != 0 || eval.HierarchyOutsideConfigured != 6848 {
		t.Fatalf("unexpected server hierarchy: %+v", eval.Hierarchy)
	}
	for _, hop := range report.PreviousHops {
		if hop.MAC != truth.PreviousMAC && hop.TowardUpstream != nil {
			t.Fatalf("local client or capture host %s analyzed", hop.MAC)
		}
	}

	// --server and --span override detection.
	forced, err := analyzer.ReportWith(discovery.ReportOptions{Mode: discovery.CaptureServer})
	if err != nil || forced.CaptureMode.Mode != discovery.CaptureServer || forced.CaptureMode.Selection != discovery.ModeConfigured ||
		forced.ForwardedPackets != report.ForwardedPackets {
		t.Fatalf("configured server mode: %+v, %v", forced.CaptureMode, err)
	}
	span, err := analyzer.ReportWith(discovery.ReportOptions{Mode: discovery.CaptureSpan})
	if err != nil || span.CaptureMode.Mode != discovery.CaptureSpan || span.CaptureMode.Selection != discovery.ModeConfigured {
		t.Fatalf("configured span mode: %+v, %v", span.CaptureMode, err)
	}

	// A local subnet covering every client leaves nothing to analyze; one
	// covering only the server's segment changes nothing.
	segment := netip.MustParsePrefix("192.0.2.0/24")
	withLocal, err := analyzer.ReportWith(discovery.ReportOptions{LocalSubnets: []netip.Prefix{segment}})
	if err != nil || withLocal.ForwardedPackets != report.ForwardedPackets || withLocal.CaptureMode.LocalClientPackets != local {
		t.Fatalf("local subnet: %+v, %v", withLocal.CaptureMode, err)
	}
	if _, err := analyzer.ReportWith(discovery.ReportOptions{LocalSubnets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}); err == nil {
		t.Fatal("expected no remote clients when every source is local")
	}
	host, _ := net.ParseMAC(truth.UpstreamMAC)
	configured, err := analyzer.ReportWith(discovery.ReportOptions{Selected: host, Mode: discovery.CaptureServer})
	if err != nil || configured.Selection != "configured" || configured.ForwardedPackets != report.ForwardedPackets {
		t.Fatalf("configured capture host: %v", err)
	}
}

// Span fixtures stay in span mode under detection.
func TestSpanCapturesNotDetectedAsServer(t *testing.T) {
	for _, scenario := range []string{"routed-subnets", "translated", "nat-gateway", "return-traffic", "hierarchy", "hierarchy-traffic"} {
		t.Run(scenario, func(t *testing.T) {
			truth, analyzer := observeScenario(t, scenario, 6)
			report, err := analyzer.Report(nil)
			if err != nil {
				t.Fatal(err)
			}
			if report.CaptureMode.Mode != discovery.CaptureSpan || report.CaptureMode.Selection != discovery.ModeDetected ||
				report.UpstreamMAC != truth.UpstreamMAC {
				t.Fatalf("span capture misdetected: %+v", report.CaptureMode)
			}
		})
	}
}
