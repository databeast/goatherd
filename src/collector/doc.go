// Package collector reads Ethernet ARP and IPv4 traffic from a pcap file or a
// live interface and passes the observations to an ObservationSink: a local
// capture point, or a RemoteSink streaming to the coordinator.
package collector
