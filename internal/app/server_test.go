package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GiangNV1836/Windows-Route-Manager-/internal/routing"
)

func TestExecRejectsFlushBeforeCallingRunner(t *testing.T) {
	config, err := OpenConfig(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	runnerCalled := false
	server := NewServer("test-token", config, func() {}, func(routing.Command) (ExecResult, error) {
		runnerCalled = true
		return ExecResult{}, nil
	})
	body, err := json.Marshal(commandRequest{Command: "route -f print"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/exec", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder := httptest.NewRecorder()

	server.Handler().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for -f, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if runnerCalled {
		t.Fatal("runner was called for a flush command")
	}
}

func TestAPIRequiresTokenAndLoopback(t *testing.T) {
	config, err := OpenConfig(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("test-token", config, func() {}, func(routing.Command) (ExecResult, error) {
		t.Fatal("runner must not be called")
		return ExecResult{}, nil
	})

	request := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	request.RemoteAddr = "192.0.2.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback client, got %d", recorder.Code)
	}
}

func TestParseAPIExposesFlushWarning(t *testing.T) {
	config, err := OpenConfig(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("test-token", config, func() {}, func(routing.Command) (ExecResult, error) {
		t.Fatal("parser must not execute a command")
		return ExecResult{}, nil
	})
	body, err := json.Marshal(commandRequest{
		Command: "route -p add 10.0.0.0 mask 255.0.0.0 192.168.1.1 -f",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/parse", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)

	var response struct {
		Dangerous bool `json:"dangerous"`
		Command   struct {
			Flush       bool   `json:"flush"`
			Destination string `json:"destination"`
		} `json:"command"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || !response.Dangerous ||
		!response.Command.Flush || response.Command.Destination != "10.0.0.0" {
		t.Fatalf("flush command was not fully parsed and marked dangerous: %#v", response)
	}
}

func TestConfigRejectsSavedWildcardDelete(t *testing.T) {
	config, err := OpenConfig(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("test-token", config, func() {}, func(routing.Command) (ExecResult, error) {
		t.Fatal("config validation must not execute a command")
		return ExecResult{}, nil
	})
	body := []byte(`{
		"theme":"dark",
		"window":{"x":-1,"y":-1,"width":1180,"height":820,"maximized":false},
		"commands":[{"action":"DELETE","command":"route delete 10.*","note":"unsafe"}]
	}`)
	request := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder := httptest.NewRecorder()

	server.Handler().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for saved wildcard delete, got %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestConfigAPIReportsSkippedLegacyIPv6Commands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{
		"theme":"dark",
		"window":{"x":-1,"y":-1,"width":1180,"height":820,"maximized":false},
		"commands":[{"action":"PRINT","command":"route -6 print","note":"old"}]
	}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := OpenConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("test-token", config, func() {}, func(routing.Command) (ExecResult, error) {
		t.Fatal("config lookup must not execute a command")
		return ExecResult{}, nil
	})
	request := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)

	var response struct {
		Commands []SavedCommand `json:"commands"`
		Warnings []string       `json:"warnings"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || len(response.Commands) != 0 ||
		len(response.Warnings) != 1 || !strings.Contains(response.Warnings[0], "1 lệnh IPv6") {
		t.Fatalf("unexpected config response: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAnalyzeRouteTableAPIExplainsRoutesWithoutGuessingOrigin(t *testing.T) {
	config, err := OpenConfig(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("test-token", config, func() {}, func(routing.Command) (ExecResult, error) {
		t.Fatal("route-table analysis must not execute a command")
		return ExecResult{}, nil
	})
	body := []byte(`{"output":"IPv4 Route Table\nActive Routes:\nNetwork Destination Netmask Gateway Interface Metric\n0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.2 25\n127.0.0.0 255.0.0.0 On-link 127.0.0.1 331\n"}`)
	request := httptest.NewRequest(http.MethodPost, "/api/analyze-route-table", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)

	var response struct {
		Routes []struct {
			Origin         string `json:"origin"`
			OriginEvidence string `json:"originEvidence"`
			Explanation    string `json:"explanation"`
			CommandExample string `json:"commandExample"`
		} `json:"routes"`
		Warning              string `json:"warning"`
		HasPersistentSection bool   `json:"hasPersistentSection"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || len(response.Routes) != 2 {
		t.Fatalf("unexpected route-table response: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if response.Routes[0].Origin != "Chưa xác định" || response.HasPersistentSection ||
		!strings.Contains(response.Routes[0].OriginEvidence, "không thể xác định tác giả") ||
		!strings.Contains(response.Routes[0].Explanation, "mặc định") ||
		response.Routes[0].CommandExample == "" {
		t.Fatalf("route was not explained conservatively: %#v", response.Routes[0])
	}
	if response.Routes[1].CommandExample != "" ||
		!strings.Contains(response.Warning, "không phải lịch sử lệnh") {
		t.Fatalf("special route or provenance warning is incorrect: %#v", response)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/analyze-route-table", strings.NewReader(`{"output":"not a route table"}`))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Token", "test-token")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when pasted text has no IPv4 routes, got %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestEnrichRoutesUsesProtocolWithoutGuessingFromGateway(t *testing.T) {
	routes := []routing.Route{
		{Family: "IPv4", Destination: "10.20.0.0", Mask: "255.255.0.0", Gateway: "192.168.1.1", Interface: "192.168.1.2"},
		{Family: "IPv4", Destination: "172.20.0.0", Mask: "255.255.0.0", Gateway: "On-link", Interface: "192.168.1.2"},
		{Family: "IPv4", Destination: "192.0.2.0", Mask: "255.255.255.0", Gateway: "192.168.1.1", Interface: "192.168.1.2"},
		{Family: "IPv4", Destination: "198.51.100.0", Mask: "255.255.255.0", Gateway: "On-link", Interface: "192.168.1.2"},
		{Family: "IPv4", Destination: "203.0.113.0", Mask: "255.255.255.0", Gateway: "192.168.1.1", Interface: "-", Persistent: true},
	}
	metadata := []routeMetadata{
		{DestinationPrefix: "10.20.0.0/16", NextHop: "192.168.1.1", InterfaceIndex: 8, Protocol: "NetMgmt"},
		{DestinationPrefix: "172.20.0.0/16", NextHop: "0.0.0.0", InterfaceIndex: 8, Protocol: "Local"},
	}
	interfaces := []Adapter{{Index: 8, IPv4Address: "192.168.1.2"}}

	enrichRoutes(routes, metadata, interfaces)

	if routes[0].Origin != "Managed / static candidate" || routes[0].Protocol != "NetMgmt" {
		t.Errorf("expected managed route metadata, got %#v", routes[0])
	}
	if routes[1].Origin != "Windows / interface" || routes[1].Protocol != "Local" {
		t.Errorf("expected local interface route metadata, got %#v", routes[1])
	}
	if routes[2].Origin != "Chưa xác định" || routes[2].Protocol != "" {
		t.Errorf("gateway IP alone must not imply a manual route: %#v", routes[2])
	}
	if routes[3].Origin != "Chưa xác định" || routes[3].Protocol != "" {
		t.Errorf("On-link alone must not imply an OS-generated route: %#v", routes[3])
	}
	if routes[4].Origin != "Persistent configuration" {
		t.Errorf("persistent storage must be shown as evidence without claiming an author: %#v", routes[4])
	}
}

func TestBoundedBufferTruncatesWithoutExceedingLimit(t *testing.T) {
	buffer := &boundedBuffer{limit: 5}
	if _, err := buffer.Write([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Write([]byte("56789")); err != nil {
		t.Fatal(err)
	}
	result := buffer.String()
	if len(buffer.data) != 5 || result[:5] != "12345" || !strings.Contains(result, "truncated") {
		t.Fatalf("unexpected bounded output: %q", result)
	}
}
