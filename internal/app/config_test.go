package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigPersistsThemeAndSavedCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	store, err := OpenConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	config := store.Snapshot()
	config.Theme = "light"
	config.Commands = []SavedCommand{{
		Action: "ADD", Command: "route -p add 10.1.0.0 mask 255.255.0.0 192.168.1.1",
		Note: "office route",
	}}
	if err := store.Replace(config); err != nil {
		t.Fatal(err)
	}

	reloaded, err := OpenConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	persisted := reloaded.Snapshot()
	if persisted.Theme != "light" || len(persisted.Commands) != 1 ||
		persisted.Commands[0].Note != "office route" || persisted.Window.Width != 1180 {
		t.Fatalf("unexpected persisted config: %#v", persisted)
	}
}

func TestConfigRejectsSavedFlushCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{
  "theme":"dark",
  "window":{"x":-1,"y":-1,"width":1180,"height":820,"maximized":false},
  "commands":[{"action":"PRINT","command":"route -f print","note":"unsafe"}]
}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenConfig(path); err == nil {
		t.Fatal("accepted a persisted command containing -f")
	}
}

func TestConfigIgnoresLegacyIPv6Commands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{
  "theme":"dark",
  "window":{"x":-1,"y":-1,"width":1180,"height":820,"maximized":false},
  "commands":[
    {"action":"PRINT","command":"route -6 print","note":"old IPv6 command"},
    {"action":"ADD","command":"route -p add 10.1.0.0 mask 255.255.0.0 192.168.1.1","note":"IPv4 command"}
  ]
}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := OpenConfig(path)
	if err != nil {
		t.Fatalf("legacy IPv6 command should not prevent startup: %v", err)
	}
	config := store.Snapshot()
	if len(config.Commands) != 1 || config.Commands[0].Note != "IPv4 command" {
		t.Fatalf("unexpected commands after filtering unsupported IPv6 entry: %#v", config.Commands)
	}
	if len(config.Warnings) != 1 || !strings.Contains(config.Warnings[0], "1 lệnh IPv6") {
		t.Fatalf("expected a warning about the skipped IPv6 command, got %#v", config.Warnings)
	}
}
