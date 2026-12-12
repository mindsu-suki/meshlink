package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/mindsu-suki/meshlink/internal/peer"
)

// DefaultServerURL can be overridden at build time via:
//
//	-ldflags "-X main.DefaultServerURL=https://your-domain.example.com/_p2p"
var DefaultServerURL = "http://127.0.0.1:8080/_p2p"

func main() {
	peer.DefaultServerURL = DefaultServerURL

	serverFlag := flag.String("server", envOr("P2P_SERVER", ""), "Relay server URL (default "+DefaultServerURL+")")
	configFlag := flag.String("config", envOr("P2P_CONFIG", ""), "Config JSON path (default next to executable)")
	nameFlag := flag.String("name", envOr("P2P_NAME", ""), "Device display name on first login")
	userFlag := flag.String("user", envOr("P2P_USER", ""), "Username for headless first-time login")
	passFlag := flag.String("pass", envOr("P2P_PASS", ""), "Password for headless first-time login")
	exposeFlag := flag.String("expose", envOr("P2P_EXPOSE", ""), "Local exposed services, e.g. ssh=127.0.0.1:22,rdp=127.0.0.1:3389")
	noAutoExpose := flag.Bool("no-auto-expose", false, "Disable first-run auto-detection of local 22/3389 services")
	noBrowser := flag.Bool("no-browser", false, "Do not auto-open browser during first-time login")
	relogin := flag.Bool("relogin", false, "Force re-authentication and replace saved device token")
	stunList := flag.String("stun", "", "Comma-separated custom STUN servers")
	punchTimeout := flag.Duration("punch-timeout", 2500*time.Millisecond, "P2P UDP hole punch timeout")
	disableUDP := flag.Bool("disable-udp", false, "Disable UDP P2P and force 443 WSS relay")
	updateOnly := flag.Bool("update", false, "Check and apply client update from server, then exit")
	noAutoUpdate := flag.Bool("no-auto-update", strings.EqualFold(os.Getenv("P2P_NO_AUTO_UPDATE"), "true") || os.Getenv("P2P_NO_AUTO_UPDATE") == "1", "Disable automatic self-update check on startup")
	previousPID, args := takeRelaunchPID(os.Args[1:])
	_ = flag.CommandLine.Parse(args)
	if previousPID != 0 {
		waitForProcessExit(previousPID)
	}
	if !acquireSingleInstance() {
		showMessage("MeshLink 已在运行，请查看系统托盘。")
		return
	}

	selfExe, _ := resolveSelfExecutable()
	if logFile := setupPlatformLog(selfExe); logFile != nil {
		defer logFile.Close()
	}
	cleanupOldBinary(selfExe)

	settings := defaultClientSettings()
	settingsPath := clientSettingsPath(selfExe)
	if runtime.GOOS == "windows" && settingsPath != "" {
		loaded, settingsExist, settingsErr := loadClientSettings(settingsPath)
		if settingsErr != nil {
			log.Printf("[settings] 读取设置失败，使用默认值: %v", settingsErr)
			showMessage("读取设置失败，请查看 p2p-peer.log。")
		} else {
			settings = loaded
			if !settingsExist && isAutoStartEnabled(selfExe, args) {
				settings.AutoStart = true
			}
		}
		if err := setAutoStart(settings.AutoStart, selfExe, args); err != nil {
			log.Printf("[settings] 同步开机自启失败: %v", err)
			showMessage("同步开机自启失败，请查看 p2p-peer.log。")
			settings.AutoStart = isAutoStartEnabled(selfExe, args)
		}
		if err := saveClientSettings(settingsPath, settings); err != nil {
			log.Printf("[settings] 保存设置失败: %v", err)
		}
	}
	if *noAutoUpdate || strings.EqualFold(os.Getenv("P2P_NO_AUTO_UPDATE"), "true") || os.Getenv("P2P_NO_AUTO_UPDATE") == "1" {
		settings.AutoUpdate = false
	}

	cfgPath := *configFlag
	if cfgPath == "" {
		cfgPath = peer.DefaultConfigPath()
	}

	cfg, exists, err := peer.LoadConfig(cfgPath)
	if err != nil {
		log.Printf("读取配置文件 %s 失败: %v", cfgPath, err)
		showMessage("读取配置失败，请查看 p2p-peer.log。")
		os.Exit(1)
	}
	if !exists || cfg == nil {
		cfg = &peer.PeerConfig{
			Server:     DefaultServerURL,
			DeviceName: peer.DefaultDeviceName(),
			AutoMap:    true,
		}
	}
	if *serverFlag != "" {
		cfg.Server = peer.NormalizeServerHTTP(*serverFlag)
	}
	if cfg.Server == "" {
		cfg.Server = DefaultServerURL
	} else {
		cfg.Server = peer.NormalizeServerHTTP(cfg.Server)
	}
	if *nameFlag != "" {
		cfg.DeviceName = *nameFlag
	}
	if cfg.DeviceName == "" {
		cfg.DeviceName = peer.DefaultDeviceName()
	}

	// Configure exposed local services
	if *exposeFlag != "" {
		parsed, err := peer.ParseExposeFlag(*exposeFlag)
		if err != nil {
			log.Printf("解析 -expose 失败: %v", err)
			showMessage("解析服务配置失败，请查看 p2p-peer.log。")
			os.Exit(1)
		}
		cfg.Expose = parsed
	} else if !exists && !*noAutoExpose {
		detected := peer.DetectLocalServices()
		cfg.Expose = detected
		if len(detected) > 0 {
			log.Printf("[init] 已自动检测到本机可暴露服务: %v（可在 %s 中随时修改）", detected, cfgPath)
		}
	}

	// Authenticate if no saved device token yet
	if *updateOnly && (cfg.DeviceToken == "" || cfg.DeviceID == "") {
		log.Printf("[update] 尚未绑定设备，请先直接运行一次完成登录后再执行 -update")
		showMessage("请先绑定设备再更新。")
		os.Exit(1)
	}

	ensureAuthenticated := func() error {
		if cfg.DeviceToken != "" && cfg.DeviceID != "" && !*relogin {
			return nil
		}
		var devID, devName, devTok, accKey, uname string
		var authErr error
		if *userFlag != "" && *passFlag != "" {
			log.Printf("[auth] 正在使用账号 %s 绑定设备 %s ...", *userFlag, cfg.DeviceName)
			devID, devName, devTok, accKey, uname, authErr = peer.LoginDirect(cfg.Server, *userFlag, *passFlag, cfg.DeviceName)
		} else {
			devID, devName, devTok, accKey, uname, authErr = peer.LoginViaBrowserCode(cfg.Server, cfg.DeviceName, !*noBrowser)
		}
		if authErr != nil {
			return authErr
		}
		cfg.DeviceID = devID
		cfg.DeviceName = devName
		cfg.DeviceToken = devTok
		cfg.AccountKey = accKey
		cfg.Username = uname
		*relogin = false
		if err := peer.SaveConfig(cfgPath, cfg); err != nil {
			log.Printf("[warn] 保存配置到 %s 失败: %v", cfgPath, err)
		} else {
			log.Printf("[auth] 绑定成功！账号=%s 设备=%s(%s)，配置已保存至 %s", uname, devName, devID, cfgPath)
		}
		return nil
	}

	newPeerApp := func() (*peer.App, error) {
		var stuns []string
		if *stunList != "" {
			for _, value := range strings.Split(*stunList, ",") {
				if value = strings.TrimSpace(value); value != "" {
					stuns = append(stuns, value)
				}
			}
		}
		return peer.NewApp(cfg, peer.Options{
			STUNs:        stuns,
			PunchTimeout: *punchTimeout,
			DisableUDP:   *disableUDP,
			ConfigPath:   cfgPath,
		})
	}

	performUpdate := func() (bool, string, error) {
		if selfExe == "" {
			return false, "", nil
		}
		return checkAndSelfUpdate(cfg.Server, cfg.DeviceToken, selfExe, runtime.GOOS, runtime.GOARCH)
	}

	relaunch := func() error {
		return relaunchUpdated(selfExe, args)
	}

	if *exposeFlag != "" || *serverFlag != "" {
		_ = peer.SaveConfig(cfgPath, cfg)
	}

	if *updateOnly {
		updated, newSHA, updateErr := performUpdate()
		if updateErr != nil {
			log.Printf("[update] 更新失败: %v", updateErr)
			showMessage("更新失败，请查看 p2p-peer.log。")
			os.Exit(1)
		}
		if updated {
			log.Printf("[update] 已更新至最新版本 (SHA256 %s)", shortHash(newSHA))
		} else {
			log.Printf("[update] 当前已是最新版本 (SHA256 %s)", shortHash(newSHA))
		}
		return
	}

	if settings.AutoUpdate && cfg.DeviceToken != "" && os.Getenv("P2P_SKIP_UPDATE") != "1" {
		updated, newSHA, updateErr := performUpdate()
		if updateErr != nil {
			log.Printf("[update] 检查/自动更新跳过: %v（将继续运行当前版本）", updateErr)
		} else if updated {
			log.Printf("[update] 更新完成 (SHA256 %s)，正在自动拉起新版本...", shortHash(newSHA))
			if err := relaunch(); err != nil {
				log.Printf("[update] 自动拉起新版本失败: %v（请手动重新打开程序）", err)
				showMessage("请重新双击 MeshLink 启动新版。")
				os.Exit(1)
			}
			return
		}
	}

	var app *peer.App
	if settings.AutoConnect {
		if err := ensureAuthenticated(); err != nil {
			log.Printf("[auth] 设备绑定失败: %v", err)
			showMessage("绑定失败，请查看 p2p-peer.log。")
			os.Exit(1)
		}
		app, err = newPeerApp()
		if err != nil {
			log.Printf("初始化客户端失败: %v", err)
			showMessage("启动失败，请查看 p2p-peer.log。")
			os.Exit(1)
		}
	}

	log.Printf("[peer] MeshLink 已启动 | 设备=%s (%s) | 暴露服务=%v | 控制台=%s/",
		cfg.DeviceName, cfg.DeviceID, cfg.Expose, cfg.Server)

	platformOpts := platformOptions{
		Settings:     settings,
		SettingsPath: settingsPath,
		SelfExe:      selfExe,
		Args:         args,
		Connect: func() (*peer.App, error) {
			if err := ensureAuthenticated(); err != nil {
				return nil, err
			}
			return newPeerApp()
		},
		CheckUpdate: func() (bool, error) {
			if cfg.DeviceToken == "" {
				return false, errors.New("请先连接并绑定设备")
			}
			updated, _, updateErr := performUpdate()
			if updateErr != nil {
				return false, updateErr
			}
			if updated {
				if err := relaunch(); err != nil {
					return false, err
				}
			}
			return updated, nil
		},
	}

	if err := runPlatform(app, cfg.Server, platformOpts); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("[peer] 已停止: %v", err)
		if strings.Contains(err.Error(), "解绑") || strings.Contains(err.Error(), "令牌已失效") {
			cfg.DeviceToken = ""
			cfg.DeviceID = ""
			_ = peer.SaveConfig(cfgPath, cfg)
			log.Printf("[peer] 已清除失效凭证，下次运行将重新引导登录绑定")
		}
		showMessage("MeshLink 已停止，请查看 p2p-peer.log。")
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
