package reporter

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/databeast/goatherd/internal/discovery"
)

func TestNATLeadInSummaryTextAndJSONLD(t *testing.T) {
	a := discovery.New(6)
	up := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	prev := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	// 10.0.0.1 is seen at two depths: a gateway and a host translated behind it.
	for _, item := range []struct {
		ip  string
		ttl uint8
	}{{"10.0.0.1", 64}, {"10.0.0.2", 64}, {"10.0.0.1", 63}} {
		a.ObserveIPv4Ethernet(prev, up, net.ParseIP(item.ip), net.IPv4(8, 8, 8, 8), item.ttl)
	}
	report, err := a.Report(up)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := WriteSummary(&out, "text", report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "possible NAT gateway 10.0.0.1 (hops 0,1; initial TTLs 64)") {
		t.Fatalf("missing NAT lead: %s", out.String())
	}
	out.Reset()
	if err := WriteSummary(&out, "jsonld", report); err != nil {
		t.Fatal(err)
	}
	var got Summary
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	nodes := got.PreviousHops[0].Hierarchy
	if len(nodes) != 1 || len(nodes[0].NATLeads) != 1 || nodes[0].NATLeads[0].Address != "10.0.0.1" {
		t.Fatalf("missing JSON-LD NAT lead: %+v", nodes)
	}
}
