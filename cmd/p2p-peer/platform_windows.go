//go:build windows

package main

import (
	"context"
	_ "embed"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"fyne.io/systray"
	"golang.org/x/sys/windows"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

//go:embed tray.ico
var trayIcon []byte

const (
	instanceMutexName = "Local\\MeshLinkPeer"
	statusInterval    = 3 * time.Second
)

// setupPlatformLog starts a fresh p2p-peer.log next to the executable. The
// file is truncated on every start, so it only ever holds the current run.
func setupPlatformLog(exePath string) io.Closer {
	if exePath == "" {
		return nil
	}
	logPath := filepath.Join(filepath.Dir(exePath), logFileName)
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		showMessage("无法写入日志，请将 MeshLink 放到可写的目录后重新启动。")
		return nil
	}
	log.SetFlags(log.LstdFlags)
	log.SetOutput(file)
	// The background build has no console, so anything printed to stdout,
	// such as the first-run authorization link, has to reach the log too.
	os.Stdout = file
	return file
}

// acquireSingleInstance reports whether this process is the first client, so
// a second double-click does not start a second engine on the same ports.
func acquireSingleInstance() bool {
	name, err := windows.UTF16PtrFromString(instanceMutexName)
	if err != nil {
		return true
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if err == windows.ERROR_ALREADY_EXISTS && handle != 0 {
		_ = windows.CloseHandle(handle)
	}
	return err != windows.ERROR_ALREADY_EXISTS
}

func showMessage(message string) {
	text, _ := windows.UTF16PtrFromString(message)
	caption, _ := windows.UTF16PtrFromString("MeshLink")
	_, _ = windows.MessageBox(0, text, caption, windows.MB_ICONINFORMATION|windows.MB_OK)
}

// waitForProcessExit blocks until the given process is gone, which lets a
// replaced build start only after its predecessor released the ports.
func waitForProcessExit(pid int) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(handle)
	_, _ = windows.WaitForSingleObject(handle, uint32((15 * time.Second).Milliseconds()))
}

func openLogFolder() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	_ = exec.Command("explorer.exe", filepath.Dir(exe)).Start()
}

func openBrowser(url string) {
	if url == "" {
		return
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func onlinePeers(snapshot peer.AppSnapshot) int {
	count := 0
	for _, item := range snapshot.Peers {
		if item.Online {
			count++
		}
	}
	return count
}

// runPlatform runs the engine in the background and owns the notification
// area icon. It returns once the user chose to quit, or once the engine
// stopped by itself.
func runPlatform(app *peer.App, consoleURL string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	started := make(chan struct{})

	systray.Run(func() {
		systray.SetIcon(trayIcon)
		systray.SetTooltip("MeshLink · 正在连接")
		status := systray.AddMenuItem("正在连接服务器…", "当前连接状态")
		status.Disable()
		systray.AddSeparator()
		repunch := systray.AddMenuItem("重新打洞", "重试尚未直连的对端")
		openLog := systray.AddMenuItem("打开日志目录", "打开日志文件所在目录")
		openWeb := systray.AddMenuItem("打开控制台", "在浏览器打开 MeshLink 控制台")
		systray.AddSeparator()
		quitItem := systray.AddMenuItem("退出 MeshLink", "停止组网并退出")

		close(started)
		go func() {
			runDone <- app.Run(ctx)
			cancel()
		}()
		go func() {
			ticker := time.NewTicker(statusInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					systray.Quit()
					return
				case <-ticker.C:
					snapshot := app.Snapshot()
					status.SetTitle(statusText(snapshot.Connected, onlinePeers(snapshot)))
				case <-repunch.ClickedCh:
					app.TriggerRepunch()
				case <-openLog.ClickedCh:
					openLogFolder()
				case <-openWeb.ClickedCh:
					openBrowser(consoleURL)
				case <-quitItem.ClickedCh:
					cancel()
					systray.Quit()
					return
				}
			}
		}()
	}, cancel)

	cancel()
	app.Close()
	select {
	case <-started:
		return <-runDone
	default:
		return nil
	}
}
