package collector

import (
	"errors"
	"net"
	"testing"

	"github.com/databeast/goatherd/internal/coordination"
	"github.com/databeast/goatherd/internal/discovery"
	"github.com/databeast/goatherd/internal/quality"
	"google.golang.org/grpc"
)

type fakeCollectClient struct {
	grpc.ClientStream
	messages []*coordination.Observation
	sendErr  error
	closeErr error
	result   *coordination.CollectResult
}

func (s *fakeCollectClient) Send(message *coordination.Observation) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.messages = append(s.messages, message)
	return nil
}

func (s *fakeCollectClient) CloseAndRecv() (*coordination.CollectResult, error) {
	return s.result, s.closeErr
}

func TestRemoteSinkMessages(t *testing.T) {
	stream := &fakeCollectClient{result: &coordination.CollectResult{Observations: 4}}
	mac := net.HardwareAddr{2, 1, 2, 3, 4, 5}
	sink, err := NewRemoteSink(stream, "recorder", 6, mac)
	if err != nil {
		t.Fatal(err)
	}
	sink.ObserveARP(mac, net.ParseIP("192.0.2.1"))
	sink.ObserveARP(mac, net.ParseIP("192.0.2.1"))
	for i := 0; i < 3; i++ {
		sink.ObserveIPv4(mac, net.ParseIP("10.0.0.1"), net.ParseIP("203.0.113.1"), 61)
	}
	sink.ObserveIPv4Packet(discovery.IPv4Observation{DstMAC: mac, SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("203.0.113.1"), TTL: 61, SYN: true})
	if len(stream.messages) != 1 {
		t.Fatalf("observations sent before a flush: %d messages", len(stream.messages))
	}
	result, err := sink.Close()
	if err != nil || result.Observations != 4 || sink.Err() != nil {
		t.Fatalf("close: %v, %v", result, err)
	}
	if len(stream.messages) != 2 {
		t.Fatalf("expected registration and one batch, got %d messages", len(stream.messages))
	}
	reg, batch := stream.messages[0].GetRegistration(), stream.messages[1].GetBatch()
	if reg.CapturePoint != "recorder" || reg.MaxHops != 6 || net.HardwareAddr(reg.UpstreamMac).String() != mac.String() {
		t.Fatalf("registration: %+v", reg)
	}
	if len(batch.Arp) != 1 || !net.IP(batch.Arp[0].Ip).Equal(net.IPv4(192, 0, 2, 1)) || len(batch.Arp[0].Ip) != 4 || len(batch.Ipv4) != 2 {
		t.Fatalf("batch: %+v", batch)
	}
	plain, syn := batch.Ipv4[0], batch.Ipv4[1]
	if !net.IP(plain.SourceIp).Equal(net.IPv4(10, 0, 0, 1)) || len(plain.DestinationMac) != 6 || plain.Ttl != 61 ||
		plain.Count != 3 || plain.TcpSyn || syn.Count != 1 || !syn.TcpSyn {
		t.Fatalf("aggregated observations: %+v, %+v", plain, syn)
	}
}

func TestRemoteSinkFlushesWhenFullAndBeforeQuality(t *testing.T) {
	stream := &fakeCollectClient{result: &coordination.CollectResult{}}
	sink, err := NewRemoteSink(stream, "point", 6, nil)
	if err != nil {
		t.Fatal(err)
	}
	mac := net.HardwareAddr{2, 1, 2, 3, 4, 5}
	for i := 0; i < maxPendingObservations; i++ {
		sink.ObserveIPv4(mac, net.IPv4(10, 0, byte(i>>8), byte(i)), net.IPv4(8, 8, 8, 8), 64)
	}
	if len(stream.messages) != 2 || len(stream.messages[1].GetBatch().Ipv4) != maxPendingObservations {
		t.Fatalf("full batch not flushed: %d messages", len(stream.messages))
	}
	sink.ObserveIPv4(mac, net.IPv4(10, 1, 0, 1), net.IPv4(8, 8, 8, 8), 64)
	sink.ObserveQuality(quality.Snapshot{Status: "running"})
	if len(stream.messages) != 4 || stream.messages[2].GetBatch() == nil || stream.messages[3].GetQualityJson() == nil {
		t.Fatal("pending observations not flushed before quality")
	}
}

func TestRemoteSinkErrors(t *testing.T) {
	sendErr := errors.New("send failed")
	if _, err := NewRemoteSink(&fakeCollectClient{sendErr: sendErr}, "point", 6, nil); !errors.Is(err, sendErr) {
		t.Fatalf("registration error: %v", err)
	}
	stream := &fakeCollectClient{result: &coordination.CollectResult{}}
	sink, err := NewRemoteSink(stream, "point", 6, nil)
	if err != nil {
		t.Fatal(err)
	}
	sink.ObserveARP(net.HardwareAddr{2, 1, 2, 3, 4, 5}, net.IPv4(192, 0, 2, 1))
	stream.sendErr = sendErr
	sink.ObserveQuality(quality.Snapshot{Status: "running"})
	stream.sendErr = nil
	sink.ObserveIPv4(net.HardwareAddr{2, 1, 2, 3, 4, 5}, net.IPv4(10, 0, 0, 1), net.IPv4(8, 8, 8, 8), 64)
	if !errors.Is(sink.Err(), sendErr) || len(stream.messages) != 1 {
		t.Fatalf("send error not retained: %v", sink.Err())
	}
	if _, err := sink.Close(); !errors.Is(err, sendErr) {
		t.Fatalf("send error not returned by close: %v", err)
	}
	closeErr := errors.New("close failed")
	stream.closeErr = closeErr
	if _, err := sink.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("close error lost: %v", err)
	}
}
