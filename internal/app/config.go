package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/GiangNV1836/Windows-Route-Manager-/internal/routing"
)

type SavedCommand struct {
	Action  string `json:"action"`
	Command string `json:"command"`
	Note    string `json:"note"`
}

type WindowConfig struct {
	X         int  `json:"x"`
	Y         int  `json:"y"`
	Width     int  `json:"width"`
	Height    int  `json:"height"`
	Maximized bool `json:"maximized"`
}

type Config struct {
	Theme    string         `json:"theme"`
	Window   WindowConfig   `json:"window"`
	Commands []SavedCommand `json:"commands"`
	Warnings []string       `json:"-"`
}

type ConfigStore struct {
	mu   sync.RWMutex
	path string
	data Config
}

func OpenConfig(path string) (*ConfigStore, error) {
	store := &ConfigStore{
		path: path,
		data: Config{
			Theme:    "dark",
			Window:   WindowConfig{X: -1, Y: -1, Width: 1180, Height: 820},
			Commands: []SavedCommand{},
		},
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 4<<20 {
		return nil, fmt.Errorf("config.json exceeds the 4 MiB safety limit")
	}
	if err := json.Unmarshal(data, &store.data); err != nil {
		return nil, err
	}
	if store.data.Theme != "light" && store.data.Theme != "dark" {
		return nil, fmt.Errorf("config.json has an invalid theme value")
	}
	if store.data.Window.Width < 800 || store.data.Window.Width > 10000 ||
		store.data.Window.Height < 560 || store.data.Window.Height > 10000 {
		return nil, fmt.Errorf("config.json has invalid window dimensions")
	}
	if store.data.Window.X < -100000 || store.data.Window.X > 100000 ||
		store.data.Window.Y < -100000 || store.data.Window.Y > 100000 {
		return nil, fmt.Errorf("config.json has invalid window position")
	}
	if store.data.Commands == nil {
		store.data.Commands = []SavedCommand{}
	}
	if len(store.data.Commands) > 500 {
		return nil, fmt.Errorf("config.json contains more than 500 saved commands")
	}
	validCommands := make([]SavedCommand, 0, len(store.data.Commands))
	unsupportedIPv6 := 0
	for _, saved := range store.data.Commands {
		if containsIPv6Flag(saved.Command) {
			unsupportedIPv6++
			continue
		}
		parsed, err := routing.ParseCommand(saved.Command)
		if err != nil || parsed.Flush ||
			parsed.Action == "delete" && containsWildcard(parsed.Destination) {
			return nil, fmt.Errorf("config.json contains an invalid or unsafe saved route command")
		}
		validCommands = append(validCommands, saved)
	}
	store.data.Commands = validCommands
	if unsupportedIPv6 > 0 {
		store.data.Warnings = []string{
			fmt.Sprintf("Đã bỏ qua %d lệnh IPv6 đã lưu vì phiên bản này chỉ hỗ trợ IPv4.", unsupportedIPv6),
		}
	}
	return store, nil
}

func (store *ConfigStore) Snapshot() Config {
	store.mu.RLock()
	defer store.mu.RUnlock()
	copy := store.data
	copy.Commands = append([]SavedCommand(nil), store.data.Commands...)
	copy.Warnings = append([]string(nil), store.data.Warnings...)
	return copy
}

func (store *ConfigStore) Replace(next Config) error {
	store.mu.Lock()
	next.Window = store.data.Window
	store.data = next
	err := store.writeLocked()
	store.mu.Unlock()
	return err
}

func (store *ConfigStore) SetWindow(window WindowConfig) {
	store.mu.Lock()
	store.data.Window = window
	store.mu.Unlock()
}

func (store *ConfigStore) UpdateWindow(window WindowConfig) error {
	store.mu.Lock()
	store.data.Window = window
	err := store.writeLocked()
	store.mu.Unlock()
	return err
}

func (store *ConfigStore) Save() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.writeLocked()
}

func (store *ConfigStore) writeLocked() error {
	if err := os.MkdirAll(filepath.Dir(store.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(store.data, "", "  ")
	if err != nil {
		return err
	}
	tempPath := store.path + ".tmp"
	if err := os.WriteFile(tempPath, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tempPath, store.path); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

func containsWildcard(destination string) bool {
	for _, character := range destination {
		if character == '*' {
			return true
		}
	}
	return false
}

func containsIPv6Flag(command string) bool {
	for _, field := range strings.Fields(command) {
		if strings.EqualFold(field, "-6") {
			return true
		}
	}
	return false
}
