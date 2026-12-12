//go:build windows

package main

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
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

var instanceMutex windows.Handle

type engineResult struct {
	generation int
	err        error
}

type connectResult struct {
	app *peer.App
	err error
}

type updateResult struct {
	updated bool
	err     error
}

type windowsEngine struct {
	mu         sync.Mutex
	app        *peer.App
	cancel     context.CancelFunc
	done       chan engineResult
	generation int
}

func (e *windowsEngine) start(parent context.Context, app *peer.App) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked()
	runCtx, cancel := context.WithCancel(parent)
	e.generation++
	generation := e.generation
	e.app = app
	e.cancel = cancel
	e.done = make(chan engineResult, 1)
	done := e.done
	go func() {
		done <- engineResult{generation: generation, err: app.Run(runCtx)}
	}()
}

func (e *windowsEngine) stopLocked() {
	e.generation++
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	if e.app != nil {
		e.app.Close()
		e.app = nil
	}
	e.done = nil
}

func (e *windowsEngine) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked()
}

func (e *windowsEngine) current() (*peer.App, <-chan engineResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.app, e.done
}

func (e *windowsEngine) finished(result engineResult) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.app == nil || result.generation != e.generation {
		return false
	}
	e.app = nil
	e.cancel = nil
	e.done = nil
	e.generation++
	return true
}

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
	os.Stdout = file
	return file
}

func acquireSingleInstance() bool {
	name, err := windows.UTF16PtrFromString(instanceMutexName)
	if err != nil {
		return true
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		return false
	}
	instanceMutex = handle
	return true
}

func showMessage(message string) {
	text, _ := windows.UTF16PtrFromString(message)
	caption, _ := windows.UTF16PtrFromString("MeshLink")
	_, _ = windows.MessageBox(0, text, caption, windows.MB_ICONINFORMATION|windows.MB_OK)
}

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

func runPlatform(initialApp *peer.App, consoleURL string, opts platformOptions) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	engine := &windowsEngine{}
	if initialApp != nil {
		engine.start(ctx, initialApp)
	}
	started := make(chan struct{})
	eventDone := make(chan struct{})
	var terminalErr error

	systray.Run(func() {
		systray.SetIcon(trayIcon)
		systray.SetTooltip("MeshLink")
		status := systray.AddMenuItem("未连接", "当前连接状态")
		status.Disable()
		systray.AddSeparator()
		autoStart := systray.AddMenuItemCheckbox("开机自启", "登录 Windows 后自动启动 MeshLink", opts.Settings.AutoStart)
		autoConnect := systray.AddMenuItemCheckbox("自动连接", "启动时自动连接，取消后立即断开当前连接", opts.Settings.AutoConnect)
		autoUpdate := systray.AddMenuItemCheckbox("自动更新", "启动时检查并下载服务端的新版本", opts.Settings.AutoUpdate)
		systray.AddSeparator()
		repunch := systray.AddMenuItem("重新打洞", "重试尚未直连的对端")
		checkUpdate := systray.AddMenuItem("立即检查更新", "立即从服务端检查并下载新版本")
		openLog := systray.AddMenuItem("打开日志目录", "打开日志文件所在目录")
		openWeb := systray.AddMenuItem("打开控制台", "在浏览器打开 MeshLink 控制台")
		systray.AddSeparator()
		quitItem := systray.AddMenuItem("退出 MeshLink", "停止组网并退出")

		updateStatus := func() {
			app, _ := engine.current()
			if app == nil {
				status.SetTitle("自动连接已关闭")
				systray.SetTooltip("MeshLink · 自动连接已关闭")
				return
			}
			snapshot := app.Snapshot()
			status.SetTitle(statusText(snapshot.Connected, onlinePeers(snapshot)))
			systray.SetTooltip("MeshLink · " + statusText(snapshot.Connected, onlinePeers(snapshot)))
		}

		setChecked := func(item *systray.MenuItem, checked bool) {
			if checked {
				item.Check()
			} else {
				item.Uncheck()
			}
		}

		saveSettings := func() {
			if err := saveClientSettings(opts.SettingsPath, opts.Settings); err != nil {
				log.Printf("[settings] 保存设置失败: %v", err)
				showMessage("保存设置失败，请查看 p2p-peer.log。")
			}
		}

		updateStatus()
		close(started)
		go func() {
			defer close(eventDone)
			ticker := time.NewTicker(statusInterval)
			defer ticker.Stop()
			connectDone := make(chan connectResult, 1)
			updateDone := make(chan updateResult, 1)
			connecting := false
			checking := false
			for {
				app, runDone := engine.current()
				select {
				case <-ctx.Done():
					systray.Quit()
					return
				case result := <-runDone:
					if engine.finished(result) {
						if result.err != nil && !errors.Is(result.err, context.Canceled) {
							terminalErr = result.err
						}
						cancel()
						systray.Quit()
						return
					}
				case <-ticker.C:
					updateStatus()
				case <-autoStart.ClickedCh:
					opts.Settings.AutoStart = !opts.Settings.AutoStart
					if err := setAutoStart(opts.Settings.AutoStart, opts.SelfExe, opts.Args); err != nil {
						log.Printf("[settings] 设置开机自启失败: %v", err)
						showMessage("设置开机自启失败，请查看 p2p-peer.log。")
						opts.Settings.AutoStart = isAutoStartEnabled(opts.SelfExe, opts.Args)
					}
					setChecked(autoStart, opts.Settings.AutoStart)
					saveSettings()
					log.Printf("[settings] 开机自启=%v", opts.Settings.AutoStart)
				case <-autoConnect.ClickedCh:
					opts.Settings.AutoConnect = !opts.Settings.AutoConnect
					setChecked(autoConnect, opts.Settings.AutoConnect)
					if opts.Settings.AutoConnect {
						if app == nil && !connecting {
							connecting = true
							autoConnect.SetTitle("正在连接…")
							go func() {
								nextApp, err := opts.Connect()
								connectDone <- connectResult{app: nextApp, err: err}
							}()
						}
					} else {
						engine.stop()
					}
					saveSettings()
					log.Printf("[settings] 自动连接=%v", opts.Settings.AutoConnect)
				case result := <-connectDone:
					connecting = false
					autoConnect.SetTitle("自动连接")
					if result.err != nil {
						log.Printf("[settings] 自动连接失败: %v", result.err)
						if opts.Settings.AutoConnect {
							showMessage("连接失败，请查看 p2p-peer.log。")
							opts.Settings.AutoConnect = false
							setChecked(autoConnect, false)
						}
						saveSettings()
					} else if result.app != nil {
						current, _ := engine.current()
						if opts.Settings.AutoConnect && current == nil {
							engine.start(ctx, result.app)
						} else {
							result.app.Close()
						}
					}
				case <-autoUpdate.ClickedCh:
					opts.Settings.AutoUpdate = !opts.Settings.AutoUpdate
					setChecked(autoUpdate, opts.Settings.AutoUpdate)
					saveSettings()
					log.Printf("[settings] 自动更新=%v", opts.Settings.AutoUpdate)
				case <-repunch.ClickedCh:
					if app != nil {
						app.TriggerRepunch()
					}
				case <-checkUpdate.ClickedCh:
					if connecting {
						showMessage("正在连接设备，请完成连接后再检查更新。")
						continue
					}
					if !checking {
						checking = true
						checkUpdate.Disable()
						checkUpdate.SetTitle("正在检查更新…")
						go func() {
							updated, err := opts.CheckUpdate()
							updateDone <- updateResult{updated: updated, err: err}
						}()
					}
				case result := <-updateDone:
					checking = false
					checkUpdate.Enable()
					checkUpdate.SetTitle("立即检查更新")
					if result.err != nil {
						log.Printf("[update] 手动更新失败: %v", result.err)
						showMessage("更新失败，请查看 p2p-peer.log。")
					} else if result.updated {
						log.Printf("[update] 更新已下载，正在重启 MeshLink")
						cancel()
						systray.Quit()
						return
					} else {
						showMessage("当前已是最新版本。")
					}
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
	engine.stop()
	select {
	case <-started:
		<-eventDone
		return terminalErr
	default:
		return nil
	}
}
