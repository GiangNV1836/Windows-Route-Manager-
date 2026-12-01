package routing

import (
	"errors"
	"testing"
)

func TestSubnetCalculator(t *testing.T) {
	prefix, mask, ok := ParseMask("/24")
	if !ok || prefix != 24 || mask != "255.255.255.0" {
		t.Fatalf("unexpected CIDR conversion: %d %q %v", prefix, mask, ok)
	}
	prefix, _, ok = ParseMask("255.255.255.128")
	if !ok || prefix != 25 {
		t.Fatalf("unexpected dotted mask conversion: %d %v", prefix, ok)
	}
	if _, _, ok := ParseMask("255.0.255.0"); ok {
		t.Fatal("accepted a non-contiguous mask")
	}

	subnet, ok := CalculateSubnet("192.168.1.23", 24)
	if !ok || subnet.Network != "192.168.1.0" || subnet.Broadcast != "192.168.1.255" ||
		subnet.FirstHost != "192.168.1.1" || subnet.LastHost != "192.168.1.254" ||
		subnet.UsableHosts != 254 || subnet.DestinationIsNet {
		t.Fatalf("unexpected subnet: %#v", subnet)
	}
	subnet, ok = CalculateSubnet("0.0.0.0", 0)
	if !ok || subnet.Broadcast != "255.255.255.255" || subnet.UsableHosts != 4294967294 {
		t.Fatalf("unexpected /0 subnet: %#v", subnet)
	}
	subnet, ok = CalculateSubnet("10.0.0.0", 31)
	if !ok || subnet.UsableHosts != 2 || subnet.LastHost != "10.0.0.1" {
		t.Fatalf("unexpected /31 subnet: %#v", subnet)
	}
}

func TestParseRouteCommandBlocksFlushAnywhere(t *testing.T) {
	for _, input := range []string{"route -f print", "route add 10.0.0.0 -f"} {
		command, err := ParseCommand(input)
		if !command.Flush || !errors.Is(err, ErrFlush) {
			t.Errorf("expected flush rejection for %q, got %#v, %v", input, command, err)
		}
	}
}

func TestParseRouteCommand(t *testing.T) {
	command, err := ParseCommand("route -p -4 add 10.2.0.0 mask 255.255.0.0 192.168.1.1 metric 5 if 12")
	if err != nil {
		t.Fatal(err)
	}
	if !command.Persistent || command.Action != "add" ||
		command.Destination != "10.2.0.0" || command.Mask != "255.255.0.0" ||
		command.Gateway != "192.168.1.1" || command.Metric != "5" || command.Interface != "12" {
		t.Fatalf("unexpected parsed command: %#v", command)
	}
	if got := command.String(); got != "route -p -4 add 10.2.0.0 mask 255.255.0.0 192.168.1.1 metric 5 if 12" {
		t.Fatalf("unexpected generated command: %s", got)
	}
	if _, err := ParseCommand("route add 10.0.0.0 & whoami"); err == nil {
		t.Fatal("accepted shell metacharacter")
	}
}

func TestParseRouteDeleteWithOptionalGatewayAndInterface(t *testing.T) {
	tests := []struct {
		line string
		want string
	}{
		{
			line: "route -4 delete 10.20.0.0 mask 255.255.0.0 0.0.0.0 if 8",
			want: "route -4 delete 10.20.0.0 mask 255.255.0.0 0.0.0.0 if 8",
		},
	}
	for _, test := range tests {
		command, err := ParseCommand(test.line)
		if err != nil {
			t.Errorf("ParseCommand(%q): %v", test.line, err)
			continue
		}
		if got := command.String(); got != test.want {
			t.Errorf("ParseCommand(%q).String() = %q, want %q", test.line, got, test.want)
		}
	}
}

func TestParseCommandRejectsIPv6(t *testing.T) {
	for _, line := range []string{
		"route -6 print",
		"route -6 delete 2001:db8:1::/64",
		"route add 2001:db8:1::/64 mask 255.255.255.0 192.0.2.1",
	} {
		if _, err := ParseCommand(line); err == nil {
			t.Errorf("ParseCommand(%q) accepted IPv6", line)
		}
	}
}

func TestParseRouteTable(t *testing.T) {
	output := `===========================================================================
IPv4 Route Table
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       192.168.1.1    192.168.1.2     25
        127.0.0.0        255.0.0.0         On-link        127.0.0.1    331
        10.0.0.0        255.0.0.0       192.168.1.1    192.168.1.2     15
Persistent Routes:
  10.0.0.0      255.0.0.0      192.168.1.1       5
`
	routes := ParseRouteTable(output)
	if len(routes) != 3 || routes[0].Category != "Default Route" ||
		routes[1].Category != "Loopback" || !routes[2].Persistent || routes[2].Metric != 15 {
		t.Fatalf("unexpected route table: %#v", routes)
	}
}

func TestParseRouteTableIgnoresIPv6(t *testing.T) {
	routes := ParseRouteTable(`IPv6 Route Table
	Active Routes:
	 If Metric Network Destination      Gateway
	  1    331 ::1/128                  On-link
	IPv4 Route Table
	Active Routes:
	Network Destination        Netmask          Gateway       Interface  Metric
	          0.0.0.0          0.0.0.0       192.0.2.1      192.0.2.2      10
	`)
	if len(routes) != 1 || routes[0].Family != "IPv4" || routes[0].Destination != "0.0.0.0" {
		t.Fatalf("expected only IPv4 routes, got %#v", routes)
	}
}

func TestParseRouteTableClassifiesSpecialDestinations(t *testing.T) {
	output := `IPv4 Route Table
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
        127.0.0.0        255.0.0.0         On-link        127.0.0.1    331
        224.0.0.0        240.0.0.0         On-link        192.168.1.2    25
        255.255.255.255  255.255.255.255   On-link        192.168.1.2    25
        169.254.0.0     255.255.0.0       On-link        169.254.1.2    25
`
	routes := ParseRouteTable(output)
	categories := map[string]string{}
	for _, route := range routes {
		categories[route.Destination] = route.Category
	}
	expected := map[string]string{
		"127.0.0.0":       "Loopback",
		"224.0.0.0":       "Multicast/Broadcast",
		"255.255.255.255": "Multicast/Broadcast",
		"169.254.0.0":     "APIPA/Link-local",
	}
	for destination, category := range expected {
		if got := categories[destination]; got != category {
			t.Errorf("destination %s: expected category %q, got %q", destination, category, got)
		}
	}
}
