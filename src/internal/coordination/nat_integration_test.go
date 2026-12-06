package coordination_test

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/databeast/goatherd/collector"
	"github.com/databeast/goatherd/internal/coordination"
	"github.com/databeast/goatherd/internal/discovery"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/test/bufconn"
)

func TestNATLeadInCoordinatorReport(t *testing.T) {
	serverTLS, clientTLS := testCertificates(t)
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	coordination.RegisterCoordinatorServer(server, coordination.NewServer())
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///localhost",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := coordination.NewCoordinatorClient(conn)
	stream, err := client.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	prev := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	sink, err := collector.NewRemoteSink(stream, "core", 6, up)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		ip  string
		ttl uint8
	}{{"10.0.0.1", 64}, {"10.0.0.2", 64}, {"10.0.0.1", 63}} {
		sink.ObserveIPv4Ethernet(prev, up, net.ParseIP(entry.ip), net.IPv4(8, 8, 8, 8), entry.ttl)
	}
	if _, err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	reports, err := readReports(ctx, client)
	if err != nil || len(reports.Reports) != 1 {
		t.Fatalf("reports: %+v, %v", reports, err)
	}
	var report discovery.Report
	if err := json.Unmarshal(reports.Reports[0].ReportJson, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.PreviousHops) != 1 || len(report.PreviousHops[0].Hierarchy) != 1 {
		t.Fatalf("missing previous-hop hierarchy: %+v", report.PreviousHops)
	}
	leads := report.PreviousHops[0].Hierarchy[0].NATLeads
	if len(leads) != 1 || leads[0].Address != "10.0.0.1" || len(leads[0].Depths) != 2 {
		t.Fatalf("missing NAT lead in coordinator report: %+v", report.PreviousHops[0].Hierarchy)
	}
}
