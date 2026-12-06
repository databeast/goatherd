package synthetic_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/synthetic"
)

func TestReturnTrafficSelectsUpstreamBySYN(t *testing.T) {
	truth, err := synthetic.Dataset("return-traffic")
	if err != nil {
		t.Fatal(err)
	}
	var outbound, inbound int
	for _, source := range truth.Sources {
		outbound += source.Packets
	}
	for _, flow := range truth.Inbound {
		inbound += flow.Packets
	}
	// Packet volume points the wrong way on this link.
	if outbound != 58 || inbound != 586 {
		t.Fatalf("unexpected fixture volume: %d outbound, %d inbound", outbound, inbound)
	}
	var capture bytes.Buffer
	if err := synthetic.WritePCAP(&capture, truth); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "return-traffic.pcap")
	if err := os.WriteFile(path, capture.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	analyzer := discovery.New(6)
	if err := collector.Observe(context.Background(), path, "", analyzer); err != nil {
		t.Fatal(err)
	}
	report, err := analyzer.Report(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []discovery.Candidate{
		{MAC: truth.UpstreamMAC, SYNPackets: 58, ARP: true},
		{MAC: truth.PreviousMAC, SYNPackets: 6, ARP: true},
	}
	if report.UpstreamMAC != truth.UpstreamMAC || !reflect.DeepEqual(report.Candidates, want) {
		t.Fatalf("selected %s from %+v", report.UpstreamMAC, report.Candidates)
	}
	if _, err := synthetic.Evaluate(truth, report); err != nil {
		t.Fatal(err)
	}
}
