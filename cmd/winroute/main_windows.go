//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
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
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/GiangNV1836/Windows-Route-Manager-/internal/app"
	"github.com/GiangNV1836/Windows-Route-Manager-/internal/routing"
	webview2 "github.com/jchv/go-webview2"
)

type elevatedRequest struct {
	Args       []string `json:"args"`
	ResultPath string   `json:"resultPath"`
}

type elevatedResponse struct {
	Output   string `json:"output"`
	ExitCode int    `json:"exitCode"`
}

type windowRect struct {
	Left, Top, Right, Bottom int32
}

var (
	user32            = syscall.NewLazyDLL("user32.dll")
	procGetWindowRect = user32.NewProc("GetWindowRect")
	procSetWindowPos  = user32.NewProc("SetWindowPos")
	procIsZoomed      = user32.NewProc("IsZoomed")
	procIsIconic      = user32.NewProc("IsIconic")
	procShowWindow    = user32.NewProc("ShowWindow")
	procMessageBox    = user32.NewProc("MessageBoxW")
	procSetDPIContext = user32.NewProc("SetProcessDpiAwarenessContext")
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--route-helper" {
		os.Exit(runElevatedHelper(os.Args[2]))
	}

	runtime.LockOSThread()
	if err := runApplication(); err != nil {
		showError("Windows Route Manager", err.Error())
		os.Exit(1)
	}
}

func runApplication() error {
	setDPIAwareness()
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("cannot locate application executable: %w", err)
	}
	appDir := filepath.Dir(executable)
	configStore, err := app.OpenConfig(filepath.Join(appDir, "config.json"))
	if err != nil {
		return fmt.Errorf("cannot read config.json beside the executable: %w", err)
	}
	config := configStore.Snapshot()
	profileDir := filepath.Join(appDir, "WebView2Data")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		return fmt.Errorf("cannot create portable WebView2 data directory: %w", err)
	}

	token, err := newToken()
	if err != nil {
		return fmt.Errorf("cannot create local API token: %w", err)
	}

	var window webview2.WebView
	serverApp := app.NewServer(token, configStore, func() {
		if window != nil {
			window.Destroy()
		}
	}, func(command routing.Command) (app.ExecResult, error) {
		return executeRoute(executable, command)
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("cannot start the local-only API server: %w", err)
	}
	httpServer := &http.Server{
		Handler:           serverApp.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	serverErrors := make(chan error, 1)
	go func() {
		if serveErr := httpServer.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serverErrors <- serveErr
		}
	}()

	window = webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  profileDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "Windows Route Manager & Analyzer",
			Width:  uint(config.Window.Width),
			Height: uint(config.Window.Height),
			IconId: 1,
			Center: config.Window.X == -1 && config.Window.Y == -1,
		},
	})
	if window == nil {
		_ = httpServer.Close()
		return errors.New("WebView2 could not be initialized. Install the Microsoft Edge WebView2 Runtime and try again.")
	}
	window.SetSize(config.Window.Width, config.Window.Height, webview2.HintNone)
	window.SetSize(800, 560, webview2.HintMin)
	if config.Window.X != -1 || config.Window.Y != -1 {
		setWindowPosition(window, config.Window)
	}
	if config.Window.Maximized {
		procShowWindow.Call(uintptr(window.Window()), 3)
	}

	url := "http://" + listener.Addr().String() + "/"
	window.Navigate(url)

	stopCapture := make(chan struct{})
	var capture sync.WaitGroup
	capture.Add(1)
	go func() {
		defer capture.Done()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if current, ok := readWindowPosition(window, configStore.Snapshot().Window); ok {
					configStore.SetWindow(current)
				}
			case <-stopCapture:
				return
			}
		}
	}()

	window.Run()
	close(stopCapture)
	capture.Wait()
	if current, ok := readWindowPosition(window, configStore.Snapshot().Window); ok {
		if err := configStore.UpdateWindow(current); err != nil {
			_ = httpServer.Close()
			return fmt.Errorf("cannot save window settings to config.json: %w", err)
		}
	}
	if err := configStore.Save(); err != nil {
		_ = httpServer.Close()
		return fmt.Errorf("cannot save config.json: %w", err)
	}
	shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelShutdown()
	if err := httpServer.Shutdown(shutdownContext); err != nil {
		return fmt.Errorf("cannot stop local API server: %w", err)
	}
	select {
	case err := <-serverErrors:
		return fmt.Errorf("local API server failed: %w", err)
	default:
	}
	return nil
}

func newToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func executeRoute(executable string, command routing.Command) (app.ExecResult, error) {
	result := app.ExecResult{Command: command.String()}
	args := command.Args()
	if command.Action == "print" || app.IsAdministratorForExecution() {
		output, err := runProcess(systemRouteExecutable(), args...)
		result.Output = output
		result.ExitCode = processExitCode(err)
		var exitError *exec.ExitError
		if err != nil && !errors.As(err, &exitError) {
			return result, fmt.Errorf("route.exe failed: %w: %s", err, strings.TrimSpace(output))
		}
		return result, nil
	}

	tempDir, err := os.MkdirTemp("", "winroute-uac-*")
	if err != nil {
		return result, fmt.Errorf("cannot prepare the UAC helper: %w", err)
	}
	defer os.RemoveAll(tempDir)
	requestPath := filepath.Join(tempDir, "request.json")
	resultPath := filepath.Join(tempDir, "result.json")
	requestData, err := json.Marshal(elevatedRequest{Args: args, ResultPath: resultPath})
	if err != nil {
		return result, fmt.Errorf("cannot encode elevated route request: %w", err)
	}
	if err := os.WriteFile(requestPath, requestData, 0o600); err != nil {
		return result, fmt.Errorf("cannot write elevated route request: %w", err)
	}
	script := "$exe = " + quotePowerShell(executable) + "\n" +
		"$request = " + quotePowerShell(requestPath) + "\n" +
		"$arguments = '--route-helper \"' + $request + '\"'\n" +
		"$process = Start-Process -FilePath $exe -ArgumentList $arguments -Verb RunAs -Wait -PassThru\n" +
		"exit $process.ExitCode"
	encoded := encodePowerShell(script)
	powershell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	uacContext, cancelUAC := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancelUAC()
	commandProcess := exec.CommandContext(uacContext, powershell, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded)
	uacOutput, uacErr := runLimitedProcess(commandProcess, 64<<10)

	resultFile, readErr := os.Open(resultPath)
	if readErr == nil {
		resultData, readErr := io.ReadAll(io.LimitReader(resultFile, (4<<20)+1))
		_ = resultFile.Close()
		if readErr != nil || len(resultData) > 4<<20 {
			return result, errors.New("elevated route helper result exceeded the safety limit")
		}
		var elevated elevatedResponse
		if err := json.Unmarshal(resultData, &elevated); err != nil {
			return result, fmt.Errorf("cannot read elevated route result: %w", err)
		}
		result.Output = elevated.Output
		result.ExitCode = elevated.ExitCode
		return result, nil
	}
	if uacErr != nil {
		if errors.Is(uacContext.Err(), context.DeadlineExceeded) {
			return result, errors.New("UAC elevation timed out after 2 minutes")
		}
		details := strings.TrimSpace(uacOutput)
		if details == "" {
			details = uacErr.Error()
		}
		return result, fmt.Errorf("UAC elevation was cancelled or failed: %s", details)
	}
	return result, fmt.Errorf("elevated route helper exited without returning a result")
}

func runElevatedHelper(requestPath string) int {
	cleanRequestPath, err := filepath.Abs(requestPath)
	if err != nil {
		return 1
	}
	tempRoot, err := filepath.Abs(os.TempDir())
	if err != nil || filepath.Base(filepath.Dir(cleanRequestPath)) == "" ||
		filepath.Base(cleanRequestPath) != "request.json" ||
		!strings.HasPrefix(filepath.Base(filepath.Dir(cleanRequestPath)), "winroute-uac-") {
		return 1
	}
	relative, err := filepath.Rel(tempRoot, filepath.Dir(cleanRequestPath))
	if err != nil || relative == "." || strings.HasPrefix(relative, "..") || filepath.IsAbs(relative) {
		return 1
	}
	requestFile, err := os.Open(cleanRequestPath)
	if err != nil {
		return 1
	}
	data, readErr := io.ReadAll(io.LimitReader(requestFile, (64<<10)+1))
	_ = requestFile.Close()
	if readErr != nil || len(data) > 64<<10 {
		return 1
	}
	var request elevatedRequest
	if err := json.Unmarshal(data, &request); err != nil {
		return 1
	}
	resultPath, err := filepath.Abs(request.ResultPath)
	if err != nil || filepath.Dir(resultPath) != filepath.Dir(cleanRequestPath) ||
		filepath.Base(resultPath) != "result.json" {
		return 1
	}
	for _, arg := range request.Args {
		if strings.EqualFold(arg, "-f") {
			return writeHelperResult(resultPath, elevatedResponse{
				Output: ErrFlushMessage, ExitCode: 1,
			})
		}
		if strings.ContainsAny(arg, "&|;<>^%`\r\n\"'") {
			return writeHelperResult(resultPath, elevatedResponse{
				Output: "Unsafe route argument rejected.", ExitCode: 1,
			})
		}
	}
	parsed, err := routing.ParseCommand("route " + strings.Join(request.Args, " "))
	if err != nil || parsed.Action == "print" ||
		parsed.Action == "delete" && strings.Contains(parsed.Destination, "*") {
		message := "Lệnh route nâng quyền không hợp lệ."
		if err != nil {
			message = err.Error()
		}
		return writeHelperResult(resultPath, elevatedResponse{Output: message, ExitCode: 1})
	}
	output, runErr := runProcess(systemRouteExecutable(), parsed.Args()...)
	response := elevatedResponse{Output: output, ExitCode: processExitCode(runErr)}
	if runErr != nil && response.Output == "" {
		response.Output = runErr.Error()
	}
	return writeHelperResult(resultPath, response)
}

const ErrFlushMessage = "Từ chối -f: cờ này có thể xóa toàn bộ bảng định tuyến Windows."

func systemRouteExecutable() string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "route.exe")
}

func writeHelperResult(path string, response elevatedResponse) int {
	if path == "" {
		return 1
	}
	data, err := json.Marshal(response)
	if err != nil {
		return 1
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return 1
	}
	return response.ExitCode
}

func runProcess(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	return runLimitedProcess(command, 4<<20)
}

func runLimitedProcess(command *exec.Cmd, limit int) (string, error) {
	output := &limitedBuffer{limit: limit}
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	return output.String(), err
}

type limitedBuffer struct {
	mu        sync.Mutex
	data      []byte
	limit     int
	truncated bool
}

func (buffer *limitedBuffer) Write(data []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	available := buffer.limit - len(buffer.data)
	if available > 0 {
		if available > len(data) {
			available = len(data)
		}
		buffer.data = append(buffer.data, data[:available]...)
	}
	if available < len(data) {
		buffer.truncated = true
	}
	return len(data), nil
}

func (buffer *limitedBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	result := string(buffer.data)
	if buffer.truncated {
		result += "\n[Output truncated at the safety limit.]"
	}
	return result
}

func processExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		return exitError.ExitCode()
	}
	return 1
}

func quotePowerShell(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func encodePowerShell(script string) string {
	wide := utf16.Encode([]rune(script))
	encoded := make([]byte, len(wide)*2)
	for index, value := range wide {
		binary.LittleEndian.PutUint16(encoded[index*2:], value)
	}
	return base64.StdEncoding.EncodeToString(encoded)
}

func readWindowPosition(window webview2.WebView, previous app.WindowConfig) (app.WindowConfig, bool) {
	handle := uintptr(window.Window())
	if handle == 0 {
		return app.WindowConfig{}, false
	}
	minimized, _, _ := procIsIconic.Call(handle)
	if minimized != 0 {
		return previous, true
	}
	var rect windowRect
	result, _, _ := procGetWindowRect.Call(handle, uintptr(unsafe.Pointer(&rect)))
	if result == 0 || rect.Right <= rect.Left || rect.Bottom <= rect.Top {
		return app.WindowConfig{}, false
	}
	maximized, _, _ := procIsZoomed.Call(handle)
	if maximized != 0 {
		previous.Maximized = true
		return previous, true
	}
	return app.WindowConfig{
		X: int(rect.Left), Y: int(rect.Top),
		Width: int(rect.Right - rect.Left), Height: int(rect.Bottom - rect.Top),
		Maximized: false,
	}, true
}

func setWindowPosition(window webview2.WebView, config app.WindowConfig) {
	handle := uintptr(window.Window())
	if handle == 0 {
		return
	}
	procSetWindowPos.Call(
		handle, 0, uintptr(config.X), uintptr(config.Y),
		uintptr(config.Width), uintptr(config.Height), 0x0004|0x0010,
	)
}

func showError(title, message string) {
	titlePointer, _ := syscall.UTF16PtrFromString(title)
	messagePointer, _ := syscall.UTF16PtrFromString(message)
	procMessageBox.Call(0, uintptr(unsafe.Pointer(messagePointer)), uintptr(unsafe.Pointer(titlePointer)), 0x10)
}

func setDPIAwareness() {
	if result, _, _ := procSetDPIContext.Call(^uintptr(3)); result != 0 {
		return
	}
	shcore := syscall.NewLazyDLL("shcore.dll")
	procSetProcessDPIAwareness := shcore.NewProc("SetProcessDpiAwareness")
	procSetProcessDPIAwareness.Call(2)
}
