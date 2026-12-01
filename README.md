# Windows Route Manager & Analyzer

Go desktop app for safely viewing and managing Windows routes. The UI is
embedded in the executable and hosted in a native WebView2 window; its local
API listens only on `127.0.0.1`.

## Build a portable Windows executable

Requirements: Go 1.24+ and the Microsoft Edge WebView2 Runtime on the target
Windows 10/11 computer. The runtime is supplied by Windows/Edge and is not
bundled into the application executable.

```sh
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o dist/WinRouteManagerPortable.exe ./cmd/winroute
```

The executable contains the Go application, frontend, and WebView2 loader.
On first run it creates `config.json` and `WebView2Data/` beside the executable;
keep the folder writable for portable settings and WebView2 data.
The executable window and application header use the bundled route-network icon.
GitHub Actions builds the `windows/amd64` target (64-bit Intel/AMD) on every
push and pull request, and uploads `WinRouteManagerPortable.exe` as a workflow
artifact retained for 14 days.

## Safety and operation

- `ADD`, `CHANGE`, and `DELETE` request Administrator permission through UAC
  when the app is not already elevated. Validated arguments are passed directly
  to `route.exe`, never through a command shell.
- Commands containing `-f` are marked dangerous and rejected by the backend.
  Wildcard route deletion is also blocked.
- Interface and route scans use Windows networking PowerShell cmdlets and
  `route.exe`; only IPv4 routes are supported and scanned. The application does
  not need internet access.
- The analyzer accepts pasted IPv4 `route print` output from another computer.
  It explains current routes and may show a command template for a similar
  route; the pasted table does not reveal the original command, route author,
  or interface index.
- Route-origin labels use `Get-NetRoute` protocol metadata where an exact
  interface/route match is available. `On-link`, a gateway IP, or persistence
  alone does not identify who created a route; ambiguous cases are labeled
  unknown rather than guessed. Special destination categories describe address
  ranges, not route authorship.
- Saved commands, theme, and window placement are stored in adjacent
  `config.json`. Legacy saved IPv6 commands are skipped with a warning; IPv4
  commands remain available.

The supplied HTML files were design references only and are not required at
runtime; the production UI is embedded at build time.
