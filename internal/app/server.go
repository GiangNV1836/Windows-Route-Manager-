package app

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GiangNV1836/Windows-Route-Manager-/internal/routing"
)

type Adapter struct {
	Index       int    `json:"index"`
	Alias       string `json:"alias"`
	Description string `json:"description"`
	IPv4Address string `json:"ipv4Address"`
	MacAddress  string `json:"macAddress"`
	Gateway     string `json:"gateway"`
}

type routeMetadata struct {
	DestinationPrefix string `json:"destinationPrefix"`
	NextHop           string `json:"nextHop"`
	InterfaceIndex    int    `json:"interfaceIndex"`
	Protocol          string `json:"protocol"`
}

type networkScan struct {
	Interfaces []Adapter       `json:"interfaces"`
	Routes     []routeMetadata `json:"routes"`
}

type ScanResult struct {
	Computer   string          `json:"computer"`
	ScannedAt  string          `json:"scannedAt"`
	Interfaces []Adapter       `json:"interfaces"`
	RoutePrint string          `json:"routePrint"`
	Routes     []routing.Route `json:"routes"`
}

type commandRequest struct {
	Command string `json:"cmd"`
}

type routeTableRequest struct {
	Output string `json:"output"`
}

type routeTableEntry struct {
	routing.Route
	Explanation    string `json:"explanation"`
	CommandExample string `json:"commandExample,omitempty"`
}

type apiError struct {
	Error string `json:"error"`
}

type ExecResult struct {
	Command  string `json:"command"`
	Output   string `json:"output"`
	ExitCode int    `json:"exitCode"`
}

type Server struct {
	token    string
	config   *ConfigStore
	shutdown func()
	execute  func(routing.Command) (ExecResult, error)
	mux      *http.ServeMux
}

func NewServer(token string, config *ConfigStore, shutdown func(), execute func(routing.Command) (ExecResult, error)) *Server {
	server := &Server{token: token, config: config, shutdown: shutdown, execute: execute}
	server.mux = http.NewServeMux()
	server.mux.HandleFunc("/", server.handleIndex)
	server.mux.HandleFunc("/api/ping", server.handlePing)
	server.mux.HandleFunc("/api/scan", server.handleScan)
	server.mux.HandleFunc("/api/parse", server.handleParse)
	server.mux.HandleFunc("/api/analyze-route-table", server.handleAnalyzeRouteTable)
	server.mux.HandleFunc("/api/exec", server.handleExec)
	server.mux.HandleFunc("/api/config", server.handleConfig)
	server.mux.HandleFunc("/api/shutdown", server.handleShutdown)
	return server
}

func (server *Server) Handler() http.Handler {
	return server.localOnly(server.mux)
}

func (server *Server) authorized(request *http.Request) bool {
	token := request.Header.Get("X-Token")
	return subtle.ConstantTimeCompare([]byte(token), []byte(server.token)) == 1
}

func (server *Server) localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		host, _, err := net.SplitHostPort(request.RemoteAddr)
		if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			http.Error(writer, "loopback connections only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func (server *Server) handleIndex(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" || request.Method != http.MethodGet {
		http.NotFound(writer, request)
		return
	}
	page, err := uiPage()
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err)
		return
	}
	page = strings.ReplaceAll(page, "__RM_TOKEN__", server.token)
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(writer, page)
}

func (server *Server) handlePing(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, http.MethodGet) {
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"admin": isAdministrator(), "computer": hostname()})
}

func (server *Server) handleScan(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, http.MethodGet) {
		return
	}
	if request.URL.Query().Has("family") {
		writeError(writer, http.StatusBadRequest, errors.New("chỉ hỗ trợ quét route IPv4"))
		return
	}
	result, err := scanWindows()
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err)
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func (server *Server) handleParse(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, http.MethodPost) {
		return
	}
	var body commandRequest
	if err := decodeJSON(request.Body, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err)
		return
	}
	command, err := routing.ParseCommand(body.Command)
	response := map[string]any{
		"command":     command,
		"dangerous":   command.Flush || routing.ContainsFlushFlag(body.Command),
		"explanation": command.Explain(),
	}
	if err != nil {
		response["error"] = err.Error()
		if errors.Is(err, routing.ErrFlush) {
			response["dangerous"] = true
		}
	}
	writeJSON(writer, http.StatusOK, response)
}

func (server *Server) handleAnalyzeRouteTable(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, http.MethodPost) {
		return
	}
	var body routeTableRequest
	if err := decodeJSON(request.Body, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(body.Output) == "" {
		writeError(writer, http.StatusBadRequest, errors.New("hãy dán nội dung bảng IPv4 từ lệnh route print"))
		return
	}
	routes := routing.ParseRouteTable(body.Output)
	if len(routes) == 0 {
		writeError(writer, http.StatusBadRequest, errors.New("không tìm thấy tuyến IPv4 hợp lệ; hãy dán bảng route print có các cột Destination, Netmask, Gateway và Interface"))
		return
	}
	entries := make([]routeTableEntry, 0, len(routes))
	hasPersistentSection := strings.Contains(strings.ToLower(body.Output), "persistent routes")
	for _, route := range routes {
		route.Origin = "Chưa xác định"
		route.OriginEvidence = "Bảng route print không chứa Protocol hoặc lịch sử tạo tuyến; không thể xác định tác giả."
		entry := routeTableEntry{
			Route:       route,
			Explanation: routing.ExplainRoute(route),
		}
		if example, ok := routing.RouteAddCommandExample(route); ok {
			entry.CommandExample = example
		}
		entries = append(entries, entry)
	}
	warning := "Đây là trạng thái route hiện tại, không phải lịch sử lệnh đã chạy. Tuyến nằm trong Persistent Routes chỉ cho biết được lưu qua lần khởi động lại, không chứng minh ai đã thêm. Lệnh mẫu (nếu có) chỉ tạo tuyến tương tự; route print không cho biết số interface để dựng lại tùy chọn if. Metric ở Active Routes có thể đã cộng metric của interface nên không thể dùng để tái tạo chính xác cấu hình ban đầu."
	if !hasPersistentSection {
		warning += " Không thấy mục Persistent Routes trong nội dung dán nên không thể kết luận tuyến nào được lưu qua lần khởi động."
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"routes":               entries,
		"warning":              warning,
		"hasPersistentSection": hasPersistentSection,
	})
}

func (server *Server) handleExec(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, http.MethodPost) {
		return
	}
	var body commandRequest
	if err := decodeJSON(request.Body, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err)
		return
	}
	command, err := routing.ParseCommand(body.Command)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, routing.ErrFlush) || routing.ContainsFlushFlag(body.Command) {
			status = http.StatusForbidden
		}
		writeError(writer, status, err)
		return
	}
	if command.Action == "delete" && strings.Contains(command.Destination, "*") {
		writeError(writer, http.StatusForbidden, errors.New("từ chối xóa tuyến wildcard để tránh xóa nhiều route ngoài ý muốn"))
		return
	}
	result, err := server.execute(command)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err)
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func (server *Server) handleConfig(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, "") {
		return
	}
	if request.Method == http.MethodGet {
		config := server.config.Snapshot()
		writeJSON(writer, http.StatusOK, struct {
			Config
			Warnings []string `json:"warnings,omitempty"`
		}{
			Config:   config,
			Warnings: config.Warnings,
		})
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", "GET, POST")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var config Config
	if err := decodeJSON(request.Body, &config); err != nil {
		writeError(writer, http.StatusBadRequest, err)
		return
	}
	if config.Theme != "dark" && config.Theme != "light" {
		writeError(writer, http.StatusBadRequest, errors.New("theme không hợp lệ"))
		return
	}
	if config.Window.Width < 800 || config.Window.Width > 10000 ||
		config.Window.Height < 560 || config.Window.Height > 10000 {
		writeError(writer, http.StatusBadRequest, errors.New("kích thước cửa sổ không hợp lệ"))
		return
	}
	if len(config.Commands) > 500 {
		writeError(writer, http.StatusBadRequest, errors.New("danh sách lệnh vượt quá 500 mục"))
		return
	}
	for _, saved := range config.Commands {
		parsed, err := routing.ParseCommand(saved.Command)
		if err != nil || parsed.Flush ||
			parsed.Action == "delete" && containsWildcard(parsed.Destination) {
			writeError(writer, http.StatusBadRequest, fmt.Errorf("lệnh đã lưu không an toàn hoặc không hợp lệ: %q", saved.Command))
			return
		}
	}
	if err := server.config.Replace(config); err != nil {
		writeError(writer, http.StatusInternalServerError, err)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]bool{"saved": true})
}

func (server *Server) handleShutdown(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAuthorized(writer, request, http.MethodPost) {
		return
	}
	writeJSON(writer, http.StatusOK, map[string]bool{"shuttingDown": true})
	go server.shutdown()
}

func (server *Server) requireAuthorized(writer http.ResponseWriter, request *http.Request, method string) bool {
	if method != "" && request.Method != method {
		writer.Header().Set("Allow", method)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !server.authorized(request) {
		writeError(writer, http.StatusUnauthorized, errors.New("token xác thực không hợp lệ"))
		return false
	}
	return true
}

func decodeJSON(reader io.Reader, target any) error {
	decoder := json.NewDecoder(io.LimitReader(reader, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("body JSON có dữ liệu thừa")
	}
	return nil
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		fmt.Fprintf(os.Stderr, "write API response: %v\n", err)
	}
}

func writeError(writer http.ResponseWriter, status int, err error) {
	writeJSON(writer, status, apiError{Error: err.Error()})
}

func scanWindows() (ScanResult, error) {
	if runtime.GOOS != "windows" {
		return ScanResult{}, errors.New("quét giao diện và bảng route chỉ hỗ trợ trên Windows")
	}
	routeOutput, err := runCommand(routeExecutable(), "print", "-4")
	if err != nil {
		return ScanResult{}, fmt.Errorf("route print thất bại: %w: %s", err, strings.TrimSpace(routeOutput))
	}
	interfaces, metadata, err := scanNetwork()
	if err != nil {
		return ScanResult{}, err
	}
	routes := routing.ParseRouteTable(routeOutput)
	enrichRoutes(routes, metadata, interfaces)
	return ScanResult{
		Computer: hostname(), ScannedAt: time.Now().Format(time.RFC3339),
		Interfaces: interfaces, RoutePrint: routeOutput,
		Routes: routes,
	}, nil
}

func scanNetwork() ([]Adapter, []routeMetadata, error) {
	const script = `$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetAdapter -IncludeHidden | ForEach-Object {
  $adapter = $_
  $ips = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress } |
    Select-Object -ExpandProperty IPAddress) -join ', '
  $gateway = Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty NextHop
  [pscustomobject]@{
    index = [int]$adapter.ifIndex
    alias = [string]$adapter.Name
    description = [string]$adapter.InterfaceDescription
    ipv4Address = [string]$ips
    macAddress = [string]$adapter.MacAddress
    gateway = [string]$gateway
  }
})
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
  [pscustomobject]@{
    destinationPrefix = [string]$_.DestinationPrefix
    nextHop = [string]$_.NextHop
    interfaceIndex = [int]$_.InterfaceIndex
    protocol = [string]$_.Protocol
  }
})
$result = [pscustomobject]@{ interfaces = $adapters; routes = $routes }
ConvertTo-Json -InputObject $result -Depth 4 -Compress`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	output, err := runLimited(command, 4<<20)
	if err != nil {
		return nil, nil, fmt.Errorf("không thể quét card mạng và metadata route bằng PowerShell: %w: %s", err, strings.TrimSpace(string(output)))
	}
	var result networkScan
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return nil, nil, fmt.Errorf("không đọc được dữ liệu card mạng và metadata route: %w", err)
	}
	if result.Interfaces == nil {
		result.Interfaces = []Adapter{}
	}
	if result.Routes == nil {
		result.Routes = []routeMetadata{}
	}
	return result.Interfaces, result.Routes, nil
}

func enrichRoutes(routes []routing.Route, metadata []routeMetadata, interfaces []Adapter) {
	indexByAddress := make(map[string]int)
	for _, adapter := range interfaces {
		for _, address := range strings.Split(adapter.IPv4Address, ", ") {
			if address != "" {
				if existing, found := indexByAddress[address]; found && existing != adapter.Index {
					indexByAddress[address] = 0
				} else if !found {
					indexByAddress[address] = adapter.Index
				}
			}
		}
	}

	metadataByKey := make(map[string]routeMetadata, len(metadata))
	ambiguousMetadata := make(map[string]bool)
	for _, item := range metadata {
		prefix, ok := canonicalPrefix(item.DestinationPrefix)
		if !ok {
			continue
		}
		key := strings.Join([]string{
			prefix,
			normalizeNextHop(item.NextHop),
			strconv.Itoa(item.InterfaceIndex),
		}, "|")
		if previous, found := metadataByKey[key]; found && previous.Protocol != item.Protocol {
			ambiguousMetadata[key] = true
		}
		metadataByKey[key] = item
	}

	for index := range routes {
		route := &routes[index]
		if route.Persistent {
			route.Origin = "Persistent configuration"
			route.OriginEvidence = "route print liệt kê tuyến trong Persistent Routes; điều này xác nhận tuyến được lưu, không xác định người hay phần mềm đã tạo."
		} else {
			route.Origin = "Chưa xác định"
			route.OriginEvidence = "route print không cho biết nguồn tạo tuyến; không có metadata Get-NetRoute khớp chính xác."
		}

		prefix, ok := routePrefix(*route)
		if !ok {
			continue
		}
		interfaceIndex := 0
		if route.Family == "IPv4" {
			interfaceIndex = indexByAddress[route.Interface]
		} else {
			interfaceIndex, _ = strconv.Atoi(route.Interface)
		}
		if interfaceIndex == 0 {
			continue
		}
		key := strings.Join([]string{
			prefix,
			normalizeNextHop(route.Gateway),
			strconv.Itoa(interfaceIndex),
		}, "|")
		if ambiguousMetadata[key] {
			route.Origin = "Chưa xác định"
			route.OriginEvidence = "Có nhiều metadata Get-NetRoute khác nhau khớp cùng tuyến; không thể xác định nguồn một cách an toàn."
			continue
		}
		item, found := metadataByKey[key]
		if !found {
			continue
		}
		route.Protocol = item.Protocol
		classifyRouteOrigin(route)
	}
}

func canonicalPrefix(value string) (string, bool) {
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		return "", false
	}
	return network.String(), true
}

func routePrefix(route routing.Route) (string, bool) {
	ip := net.ParseIP(route.Destination).To4()
	prefix, _, ok := routing.ParseMask(route.Mask)
	if ip == nil || !ok {
		return "", false
	}
	mask := net.CIDRMask(prefix, 32)
	return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String(), true
}

func normalizeNextHop(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "on-link" || value == "0.0.0.0" {
		return ""
	}
	return value
}

func classifyRouteOrigin(route *routing.Route) {
	switch strings.ToLower(strings.TrimSpace(route.Protocol)) {
	case "local", "2":
		route.Origin = "Windows / interface"
		route.OriginEvidence = "Get-NetRoute Protocol=Local: Windows đánh dấu tuyến thuộc địa chỉ/interface cục bộ; không phải bằng chứng về người cấu hình."
	case "dhcp", "19":
		route.Origin = "DHCP-generated"
		route.OriginEvidence = "Get-NetRoute Protocol=Dhcp: tuyến được gắn với cấu hình DHCP."
	case "netmgmt", "3":
		if route.Persistent {
			route.Origin = "Static / persistent configuration"
			route.OriginEvidence = "Get-NetRoute Protocol=NetMgmt và route print đánh dấu persistent; vẫn không xác định được người, Group Policy, VPN hay phần mềm quản trị đã tạo."
		} else {
			route.Origin = "Managed / static candidate"
			route.OriginEvidence = "Get-NetRoute Protocol=NetMgmt thường biểu thị tuyến được quản trị/cấu hình; không chứng minh tuyến do người dùng trực tiếp thêm."
		}
	default:
		if route.Persistent {
			route.Origin = "Persistent configuration"
			route.OriginEvidence = "Tuyến được liệt kê trong Persistent Routes; protocol không đủ để xác định tác nhân tạo tuyến."
		} else {
			route.Origin = "Chưa xác định"
			route.OriginEvidence = "Không thể suy ra nguồn tạo tuyến từ protocol này; gateway IP hoặc On-link không chứng minh tuyến là thủ công hay tự sinh."
		}
	}
}

func runCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	output, err := runLimited(command, 4<<20)
	return string(output), err
}

func routeExecutable() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return "route.exe"
	}
	return filepath.Join(root, "System32", "route.exe")
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "Windows"
	}
	return name
}

func isAdministrator() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "net.exe", "session")
	return command.Run() == nil
}

func IsAdministratorForExecution() bool {
	return isAdministrator()
}

type boundedBuffer struct {
	mu        sync.Mutex
	data      []byte
	limit     int
	truncated bool
}

func (buffer *boundedBuffer) Write(value []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	available := buffer.limit - len(buffer.data)
	if available > 0 {
		if available > len(value) {
			available = len(value)
		}
		buffer.data = append(buffer.data, value[:available]...)
	}
	if available < len(value) {
		buffer.truncated = true
	}
	return len(value), nil
}

func (buffer *boundedBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	result := string(buffer.data)
	if buffer.truncated {
		result += "\n[Output truncated at the safety limit.]"
	}
	return result
}

func runLimited(command *exec.Cmd, limit int) (string, error) {
	output := &boundedBuffer{limit: limit}
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	return output.String(), err
}
