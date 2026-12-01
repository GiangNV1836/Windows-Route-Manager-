package app

import (
	"embed"
	"strings"
)

//go:embed ui/index.html
var uiFiles embed.FS

func uiPage() (string, error) {
	content, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(content), "\r\n", "\n"), nil
}
