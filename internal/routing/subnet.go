package routing

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
)

type Subnet struct {
	Network          string `json:"network"`
	Broadcast        string `json:"broadcast"`
	FirstHost        string `json:"firstHost"`
	LastHost         string `json:"lastHost"`
	UsableHosts      uint64 `json:"usableHosts"`
	PrefixLength     int    `json:"prefixLength"`
	Mask             string `json:"mask"`
	DestinationIsNet bool   `json:"destinationIsNetwork"`
}

func ParseMask(value string) (int, string, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") {
		prefix, err := strconv.Atoi(value[1:])
		if err != nil || prefix < 0 || prefix > 32 {
			return 0, "", false
		}
		mask := net.CIDRMask(prefix, 32)
		return prefix, net.IP(mask).String(), true
	}
	ip := net.ParseIP(value)
	if ip == nil || ip.To4() == nil {
		return 0, "", false
	}
	prefix, bits := net.IPMask(ip.To4()).Size()
	if bits != 32 || prefix < 0 {
		return 0, "", false
	}
	return prefix, ip.To4().String(), true
}

func CalculateSubnet(destination string, prefix int) (Subnet, bool) {
	ip := net.ParseIP(destination)
	if ip == nil || ip.To4() == nil || prefix < 0 || prefix > 32 {
		return Subnet{}, false
	}
	bytes := ip.To4()
	address := binary.BigEndian.Uint32(bytes)
	maskBytes := net.CIDRMask(prefix, 32)
	mask := binary.BigEndian.Uint32(maskBytes)
	network := address & mask
	broadcast := network | ^mask
	first, last := network+1, broadcast-1
	hosts := (uint64(1) << uint(32-prefix)) - 2
	if prefix == 31 {
		first, last, hosts = network, broadcast, 2
	} else if prefix == 32 {
		first, last, hosts = network, network, 1
	}
	return Subnet{
		Network:          uint32IP(network),
		Broadcast:        uint32IP(broadcast),
		FirstHost:        uint32IP(first),
		LastHost:         uint32IP(last),
		UsableHosts:      hosts,
		PrefixLength:     prefix,
		Mask:             net.IP(maskBytes).String(),
		DestinationIsNet: address == network,
	}, true
}

func uint32IP(value uint32) string {
	return net.IPv4(byte(value>>24), byte(value>>16), byte(value>>8), byte(value)).String()
}
