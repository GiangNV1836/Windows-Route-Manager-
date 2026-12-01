package routing

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type Route struct {
	Family           string `json:"family"`
	Destination      string `json:"destination"`
	Mask             string `json:"mask"`
	Gateway          string `json:"gateway"`
	Interface        string `json:"interface"`
	Metric           int    `json:"metric"`
	Persistent       bool   `json:"persistent"`
	PersistentMetric int    `json:"persistentMetric,omitempty"`
	Category         string `json:"category"`
	Protocol         string `json:"protocol,omitempty"`
	Origin           string `json:"origin"`
	OriginEvidence   string `json:"originEvidence"`
}

func ParseRouteTable(output string) []Route {
	var routes []Route
	persistent := false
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
		case strings.Contains(lower, "ipv4 route table"):
			persistent = false
			continue
		}

		fields := strings.Fields(line)
		if persistent && len(fields) >= 4 &&
			validIPv4(fields[0]) && validIPv4(fields[1]) {
			metric, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil {
				continue
			}
			route := Route{
				Family: "IPv4", Destination: fields[0], Mask: fields[1],
				Gateway: fields[2], Interface: "-", Metric: metric, Persistent: true,
				PersistentMetric: metric,
			}
			route.Category = routeCategory(route.Destination, route.Mask, route.Gateway)
			persistentRoutes[routeKey(route)] = route
			continue
		}
		if len(fields) >= 5 && validIPv4(fields[0]) && validIPv4(fields[1]) {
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

	}

	for key, saved := range persistentRoutes {
		found := false
		for index := range routes {
			if routeKey(routes[index]) == key {
				routes[index].Persistent = true
				routes[index].PersistentMetric = saved.Metric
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
	if destination == "0.0.0.0" && mask == "0.0.0.0" {
		return "Default Route"
	}
	if strings.HasPrefix(destination, "127.") {
		return "Loopback"
	}
	ip := net.ParseIP(destination)
	if ipv4 := ip.To4(); ipv4 != nil && ipv4[0] == 169 && ipv4[1] == 254 {
		return "APIPA/Link-local"
	}
	if ipv4 := ip.To4(); ipv4 != nil &&
		(ipv4[0] >= 224 && ipv4[0] <= 239 || ip.Equal(net.IPv4bcast)) {
		return "Multicast/Broadcast"
	}
	if mask == "255.255.255.255" {
		return "Host Route /32"
	}
	if strings.EqualFold(gateway, "On-link") || gateway == "0.0.0.0" {
		return "On-link Subnet"
	}
	return "Network Route"
}

func ExplainRoute(route Route) string {
	destination := route.Destination
	if prefix, _, ok := ParseMask(route.Mask); ok {
		destination = fmt.Sprintf("%s/%d", destination, prefix)
	}
	switch route.Category {
	case "Default Route":
		return fmt.Sprintf("Tuyến mặc định dùng cho lưu lượng không khớp tuyến cụ thể hơn. Đích %s đi qua Next-Hop %s trên interface có địa chỉ %s.", destination, route.Gateway, route.Interface)
	case "Loopback":
		return fmt.Sprintf("Đích %s thuộc dải loopback, dùng cho lưu lượng quay về chính máy.", destination)
	case "APIPA/Link-local":
		return fmt.Sprintf("Đích %s thuộc dải IPv4 link-local/APIPA; tuyến này chỉ áp dụng trên liên kết cục bộ.", destination)
	case "Multicast/Broadcast":
		return fmt.Sprintf("Đích %s là tuyến multicast hoặc broadcast; loại tuyến này thường gắn với interface IPv4 đang hoạt động.", destination)
	case "On-link Subnet":
		return fmt.Sprintf("Đích %s được xem là kết nối trực tiếp qua interface %s, không chuyển tiếp tới router trung gian.", destination, route.Interface)
	case "Host Route /32":
		return fmt.Sprintf("Đây là tuyến tới một địa chỉ IPv4 cụ thể (%s), không phải toàn bộ subnet.", destination)
	default:
		return fmt.Sprintf("Lưu lượng tới %s được chuyển tiếp qua Next-Hop %s trên interface có địa chỉ %s.", destination, route.Gateway, route.Interface)
	}
}

func RouteAddCommandExample(route Route) (string, bool) {
	switch route.Category {
	case "Loopback", "APIPA/Link-local", "Multicast/Broadcast":
		return "", false
	}
	if _, _, ok := ParseMask(route.Mask); !ok {
		return "", false
	}
	gateway := route.Gateway
	if strings.EqualFold(gateway, "On-link") || gateway == "0.0.0.0" {
		gateway = "0.0.0.0"
	} else if !validIPv4(gateway) {
		return "", false
	}
	command := Command{
		Persistent:  route.Persistent,
		Action:      "add",
		Destination: route.Destination,
		Mask:        route.Mask,
		Gateway:     gateway,
	}
	if route.Persistent && route.PersistentMetric > 0 {
		command.Metric = strconv.Itoa(route.PersistentMetric)
	}
	if _, err := ParseCommand(command.String()); err != nil {
		return "", false
	}
	return command.String(), true
}
