package synthetic

// returnTraffic adds realistic inbound traffic to the routed-subnets
// topology: downloads ten times the outbound volume, a few internet clients
// opening connections to an internal server, and ARP from edge. By packet
// volume edge, not core, looks like the busiest gateway on the link.
func returnTraffic() Truth {
	t, _ := Dataset("routed-subnets")
	t.Scenario = "return-traffic"
	t.Description = "Routed subnets with inbound return traffic ten times the outbound volume, inbound SYNs to 10.1.0.10, and ARP from both gateways."
	t.PreviousARP = "203.0.113.2"
	for _, source := range t.Sources {
		t.Inbound = append(t.Inbound, Inbound{Source: "198.51.100.1", Destination: source.ObservedAddress,
			ObservedTTL: 50, Packets: 10 * source.Packets})
	}
	for _, client := range []string{"192.0.2.10", "192.0.2.20", "192.0.2.30"} {
		t.Inbound = append(t.Inbound, Inbound{Source: client, Destination: "10.1.0.10", ObservedTTL: 52, Packets: 2, SYN: true})
	}
	return t
}
