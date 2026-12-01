package routing

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

var ErrFlush = errors.New("từ chối thực thi -f: cờ này sẽ xóa toàn bộ bảng định tuyến")

type Command struct {
	Persistent    bool   `json:"persistent"`
	AddressFamily string `json:"addressFamily"`
	Action        string `json:"action"`
	Destination   string `json:"destination"`
	Mask          string `json:"mask"`
	Gateway       string `json:"gateway"`
	Metric        string `json:"metric"`
	Interface     string `json:"interface"`
	Flush         bool   `json:"flush"`
}

func ParseCommand(line string) (Command, error) {
	var command Command
	if len(line) > 4096 {
		return command, errors.New("lệnh vượt quá giới hạn 4096 ký tự")
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) > 64 {
		return command, errors.New("lệnh có quá nhiều tham số")
	}
	if len(fields) == 0 || !isRouteExecutable(fields[0]) {
		return command, errors.New("lệnh phải bắt đầu bằng route")
	}

	for _, field := range fields {
		if strings.ContainsAny(field, "&|;<>^%`\r\n\"'") {
			return command, errors.New("lệnh chứa ký tự không an toàn")
		}
	}

	var tokens []string
	for _, field := range fields[1:] {
		switch strings.ToLower(field) {
		case "-f":
			command.Flush = true
		case "-p":
			command.Persistent = true
		case "-4", "-6":
			family := strings.ToLower(field)
			if command.AddressFamily != "" && command.AddressFamily != family {
				return command, errors.New("không thể dùng đồng thời -4 và -6")
			}
			command.AddressFamily = family
		default:
			tokens = append(tokens, field)
		}
	}

	actionIndex := -1
	for index, token := range tokens {
		switch strings.ToLower(token) {
		case "add", "change", "delete", "print":
			actionIndex = index
			command.Action = strings.ToLower(token)
		}
		if actionIndex >= 0 {
			break
		}
	}
	if actionIndex < 0 {
		return command, errors.New("thiếu thao tác add/change/delete/print")
	}
	if actionIndex != 0 {
		return command, errors.New("các cờ -p/-4/-6 phải đặt trước thao tác")
	}
	if command.Persistent && command.Action != "add" {
		return command, errors.New("cờ -p chỉ hợp lệ với thao tác add")
	}
	args := tokens[1:]
	if len(args) == 0 {
		if command.Flush {
			return command, ErrFlush
		}
		if command.Action == "print" {
			return command, nil
		}
		return command, fmt.Errorf("thiếu Destination cho thao tác %s", command.Action)
	}
	command.Destination = args[0]
	if !validRouteDestination(command.Destination) {
		return command, fmt.Errorf("Destination không hợp lệ: %s", command.Destination)
	}
	if command.Action == "print" && len(args) > 1 {
		return command, errors.New("print chỉ nhận tối đa một Destination để lọc")
	}

	for index := 1; index < len(args); {
		switch strings.ToLower(args[index]) {
		case "mask":
			if index+1 >= len(args) {
				return command, errors.New("thiếu Subnet Mask sau từ khóa mask")
			}
			_, _, ok := ParseMask(args[index+1])
			if !ok {
				return command, fmt.Errorf("Subnet Mask không hợp lệ: %s", args[index+1])
			}
			command.Mask = args[index+1]
			index += 2
		case "metric":
			if index+1 >= len(args) || !validPositiveNumber(args[index+1], 9999) {
				return command, errors.New("metric phải là số từ 1 đến 9999")
			}
			command.Metric = args[index+1]
			index += 2
		case "if":
			if index+1 >= len(args) || !validPositiveNumber(args[index+1], 65535) {
				return command, errors.New("IF phải là số từ 1 đến 65535")
			}
			command.Interface = args[index+1]
			index += 2
		default:
			validGateway := validIPv4(args[index])
			if command.AddressFamily == "-6" {
				validGateway = validIPv6Address(args[index])
			}
			if command.Gateway != "" || !validGateway {
				return command, fmt.Errorf("tham số route không được hỗ trợ: %s", args[index])
			}
			command.Gateway = args[index]
			index++
		}
	}
	if command.Flush {
		return command, ErrFlush
	}

	if command.Action == "add" || command.Action == "change" {
		if command.AddressFamily == "-6" {
			if !validIPv6Destination(command.Destination) {
				return command, errors.New("ADD/CHANGE -6 yêu cầu Destination IPv6 hợp lệ")
			}
			if !validIPv6Address(command.Gateway) {
				return command, errors.New("ADD/CHANGE -6 yêu cầu Gateway IPv6 hợp lệ")
			}
			return command, errors.New("phân tích được lệnh IPv6 nhưng trình thực thi hiện chỉ hỗ trợ ADD/CHANGE IPv4")
		}
		if !validIPv4(command.Destination) {
			return command, errors.New("ADD/CHANGE yêu cầu Destination IPv4 hợp lệ")
		}
		if command.Mask == "" {
			return command, errors.New("ADD/CHANGE yêu cầu Subnet Mask của mạng đích")
		}
		if !validIPv4(command.Gateway) {
			return command, errors.New("ADD/CHANGE yêu cầu Gateway IPv4; dùng 0.0.0.0 cho tuyến on-link")
		}
	}
	if command.AddressFamily == "-6" && command.Action == "delete" &&
		command.Gateway != "" && !validIPv6Address(command.Gateway) {
		return command, errors.New("Gateway của lệnh -6 phải là IPv6")
	}
	return command, nil
}

func (command Command) Args() []string {
	args := make([]string, 0, 10)
	if command.Persistent {
		args = append(args, "-p")
	}
	if command.AddressFamily != "" {
		args = append(args, command.AddressFamily)
	}
	args = append(args, command.Action)
	if command.Destination != "" {
		args = append(args, command.Destination)
	}
	if command.Mask != "" {
		args = append(args, "mask", command.Mask)
	}
	if command.Gateway != "" {
		args = append(args, command.Gateway)
	}
	if command.Metric != "" {
		args = append(args, "metric", command.Metric)
	}
	if command.Interface != "" {
		args = append(args, "if", command.Interface)
	}
	return args
}

func (command Command) String() string {
	return strings.Join(append([]string{"route"}, command.Args()...), " ")
}

func (command Command) Explain() string {
	family := "IPv4/IPv6"
	if command.AddressFamily == "-4" {
		family = "IPv4"
	} else if command.AddressFamily == "-6" {
		family = "IPv6"
	}
	action := map[string]string{
		"add":    "Thêm tuyến",
		"change": "Thay đổi tuyến",
		"delete": "Xóa tuyến",
		"print":  "Hiển thị bảng định tuyến",
	}[command.Action]
	if action == "" {
		return "Không xác định được hành động route."
	}
	target := command.Destination
	if target == "" {
		target = "toàn bộ bảng định tuyến"
	}
	details := []string{fmt.Sprintf("%s %s (%s)", action, target, family)}
	if command.Mask != "" {
		details = append(details, "Subnet Mask mạng đích: "+command.Mask)
	}
	if command.Gateway != "" {
		details = append(details, "Gateway/Next-Hop mạng nguồn: "+command.Gateway)
	}
	if command.Interface != "" {
		details = append(details, "IF card mạng cục bộ: "+command.Interface)
	}
	if command.Metric != "" {
		details = append(details, "Metric: "+command.Metric)
	}
	if command.Persistent {
		details = append(details, "lưu tuyến bền vững qua khởi động lại")
	}
	return strings.Join(details, "; ") + "."
}

func ContainsFlushFlag(line string) bool {
	for _, token := range strings.Fields(line) {
		if strings.EqualFold(token, "-f") {
			return true
		}
	}
	return false
}

func isRouteExecutable(value string) bool {
	return strings.EqualFold(value, "route") || strings.EqualFold(value, "route.exe")
}

func validRouteDestination(value string) bool {
	if validIPv4(value) || net.ParseIP(value) != nil {
		return true
	}
	if strings.Contains(value, ":") {
		_, _, err := net.ParseCIDR(value)
		return err == nil
	}
	if strings.Contains(value, "*") {
		if len(value) > 15 {
			return false
		}
		parts := strings.Split(value, ".")
		if len(parts) > 4 || parts[len(parts)-1] != "*" || strings.Count(value, "*") != 1 {
			return false
		}
		for _, part := range parts[:len(parts)-1] {
			if _, err := strconv.Atoi(part); err != nil || !validIPv4Part(part) {
				return false
			}
		}
		return true
	}
	return false
}

func validIPv4(value string) bool {
	ip := net.ParseIP(value)
	return ip != nil && ip.To4() != nil
}

func validIPv6Address(value string) bool {
	ip := net.ParseIP(value)
	return ip != nil && ip.To4() == nil
}

func validIPv6Destination(value string) bool {
	if validIPv6Address(value) {
		return true
	}
	ip, _, err := net.ParseCIDR(value)
	return err == nil && ip.To4() == nil
}

func validIPv4Part(value string) bool {
	number, err := strconv.Atoi(value)
	return err == nil && number >= 0 && number <= 255
}

func validPositiveNumber(value string, maximum int) bool {
	number, err := strconv.Atoi(value)
	return err == nil && number > 0 && number <= maximum
}
