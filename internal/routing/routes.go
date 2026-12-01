package routing

import (
	"net"
	"strconv"
	"strings"
)

type Route struct {
	Family         string `json:"family"`
	Destination    string `json:"destination"`
	Mask           string `json:"mask"`
	Gateway        string `json:"gateway"`
	Interface      string `json:"interface"`
	Metric         int    `json:"metric"`
	Persistent     bool   `json:"persistent"`
	Category       string `json:"category"`
	Protocol       string `json:"protocol,omitempty"`
	Origin         string `json:"origin"`
	OriginEvidence string `json:"originEvidence"`
}

func ParseRouteTable(output string) []Route {
	var routes []Route
	persistent := false
	ipv6 := false
	persistentRoutes := make(map[string]Route)

	for _, rawLine := range strings.Split(output, "\n") {
		if len(routes) >= 10000 {
			break
		}
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "persistent routes"):
			persistent = true
			continue
		case strings.Contains(lower, "active routes"):
			persistent = false
			continue
		case strings.Contains(lower, "ipv6 route table"):
			ipv6 = true
			persistent = false
			continue
		case strings.Contains(lower, "ipv4 route table"):
			ipv6 = false
			persistent = false
			continue
		}

		fields := strings.Fields(line)
		if !ipv6 && persistent && len(fields) >= 4 &&
			validIPv4(fields[0]) && validIPv4(fields[1]) {
			metric, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil {
				continue
			}
			route := Route{
				Family: "IPv4", Destination: fields[0], Mask: fields[1],
				Gateway: fields[2], Interface: "-", Metric: metric, Persistent: true,
			}
			route.Category = routeCategory(route.Destination, route.Mask, route.Gateway)
			persistentRoutes[routeKey(route)] = route
			continue
		}
		if !ipv6 && len(fields) >= 5 && validIPv4(fields[0]) && validIPv4(fields[1]) {
			metric, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil {
				continue
			}
			route := Route{
				Family: "IPv4", Destination: fields[0], Mask: fields[1],
				Gateway: fields[2], Interface: fields[3], Metric: metric, Persistent: persistent,
			}
			route.Category = routeCategory(route.Destination, route.Mask, route.Gateway)
			routes = append(routes, route)
			continue
		}

		if ipv6 && len(fields) >= 4 {
			metric, err := strconv.Atoi(fields[1])
			if err != nil {
				continue
			}
			if _, _, err := net.ParseCIDR(fields[2]); err != nil {
				continue
			}
			route := Route{
				Family: "IPv6", Interface: fields[0], Metric: metric,
				Destination: fields[2], Gateway: fields[3], Persistent: persistent,
			}
			route.Category = routeCategory(route.Destination, "", route.Gateway)
			routes = append(routes, route)
		}
	}

	for key, saved := range persistentRoutes {
		found := false
		for index := range routes {
			if routeKey(routes[index]) == key {
				routes[index].Persistent = true
				found = true
			}
		}
		if !found && len(routes) < 10000 {
			routes = append(routes, saved)
		}
	}
	return routes
}

func routeKey(route Route) string {
	return strings.Join([]string{route.Destination, route.Mask, route.Gateway}, "|")
}

func routeCategory(destination, mask, gateway string) string {
	if destination == "0.0.0.0" && mask == "0.0.0.0" || destination == "::/0" {
		return "Default Route"
	}
	if strings.HasPrefix(destination, "127.") || destination == "::1/128" {
		return "Loopback"
	}
	ip := net.ParseIP(destination)
	if ipv4 := ip.To4(); ipv4 != nil && ipv4[0] == 169 && ipv4[1] == 254 {
		return "APIPA/Link-local"
	}
	if ipv4 := ip.To4(); ipv4 != nil &&
		(ipv4[0] >= 224 && ipv4[0] <= 239 || ip.Equal(net.IPv4bcast)) ||
		strings.HasPrefix(strings.ToLower(destination), "ff") {
		return "Multicast/Broadcast"
	}
	if mask == "255.255.255.255" {
		return "Host Route /32"
	}
	if strings.HasSuffix(destination, "/128") {
		return "Host Route /128"
	}
	if strings.EqualFold(gateway, "On-link") || gateway == "0.0.0.0" || gateway == "::" {
		return "On-link Subnet"
	}
	return "Network Route"
}
