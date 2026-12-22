# MeshLink

轻量级自托管个人 P2P 组网与端口转发工具：**UDP NAT 打洞 + QUIC mTLS 直连优先，穿透受限时自动回退 443 HTTPS/WSS 中转**。

专为跨网络访问家中/办公室电脑的 SSH、Windows 远程桌面（RDP）与本地 TCP 服务而设计：云服务器无需新开任何防火墙端口（直接挂载在现有 `443` Nginx 反代路径下），客户端免驱动、免虚拟网卡、免管理员权限，支持 Windows 与 Linux 统一单文件运行。

## 核心特性

- **多候选 P2P 直连 + 443 WSS 自动回退**：设备通过信令交换本机 LAN 私网 IPv4、全局 IPv6 和 STUN 反射地址，优先尝试 LAN 路径，再尝试 IPv6 与公网 IPv4 打洞；候选路径均失败时自动回退至同域名的 `443` WebSocket + `yamux` 中转。
- **零额外服务器端口**：Web 控制台、REST API、SSE 实时推送、信令与兜底中转全部复用标准 `443` HTTPS 入口。
- **统一跨平台单文件客户端**：不再区分被控端与主控端，同一份 Go 代码编译为 `Windows amd64`、`Linux amd64`、`Linux arm64` 零依赖静态二进制（`CGO_ENABLED=0`），既可暴露本机白名单服务，也可自动映射同账号其他在线设备的服务。
- **账号隔离与 5 设备自动组网**：单二进制服务端内嵌 Web 控制台（零外部 CDN、支持浅色/深色主题与实时 SVG 互联拓扑），同一账号最多绑定 5 台设备，首次运行通过浏览器 8 位授权码（或 CLI `-user/-pass`）一键绑定并落盘配置，后续打开自动连接组网。
- **多层安全边界**：
  - 账号密码 `bcrypt` 哈希 + 登录 IP 频率限制 + 默认关闭公开注册；
  - P2P QUIC 强制双向证书指纹校验（mTLS），且每条 QUIC / WSS 数据流首帧校验基于账号密钥的 HMAC-SHA256；
  - 每台设备仅允许转发其**本地配置白名单**（`p2p-config.json` 中的 `expose`）内声明的本地端口。

## 架构概览

```text
               [ 自托管中转服务器: p2p-relay ]
          复用 443 HTTPS (Web 控制台 + 信令 + 按需 WSS 中转)
                   /                        \
      (1) 账号设备认证 & STUN 交换            (1) 账号设备认证 & STUN 交换
         (UDP 受限时走 443 WSS 中转)             (UDP 受限时走 443 WSS 中转)
                 /                            \
                v                              v
  [ 设备 A: p2p-peer ] <--- (2) LAN / IPv6 / IPv4 候选竞速 + QUIC mTLS ---> [ 设备 B: p2p-peer ]
  自动映射本地入口 127.0.0.1:2222 / 13389                  本地白名单暴露 ssh:22 / rdp:3389
```

## 快速部署（服务端）

### 1. 准备环境变量

```bash
cp .env.example .env
# 编辑 .env 设置强密码 ADMIN_PASS
```

### 2. Docker Compose 一键构建启动

`Dockerfile` 采用多阶段构建，会自动编译服务端并同时生成预置你服务地址的 Windows / Linux 客户端供 Web 控制台直接下载：

```bash
mkdir -p data && chown 65534:65534 data
SERVER_URL=https://p2p.example.com docker compose up -d --build
```

### 3. 配置 Nginx 443 反代

参考 [`nginx.example.conf`](./nginx.example.conf)，将独立域名 `p2p.example.com` 的根路径转发到 `127.0.0.1:8080`（需开启 WebSocket `Upgrade` 与 `proxy_buffering off`），并设置 `WS_PREFIX=/`。完成后即可在浏览器访问 `https://p2p.example.com/` 登录控制台。

## 客户端使用

登录 Web 控制台后，进入左侧 **客户端下载** 页面获取对应系统二进制（或使用页面生成的 15 分钟签名 `curl` 命令）：

### Windows

1. 下载 `p2p-peer-windows-amd64.exe` 并**直接双击运行**；
2. 首次启动会自动检测本机已监听的 `22`（SSH）与 `3389`（RDP）服务，并自动打开浏览器授权页面；
3. 在浏览器点击「批准加入」后，凭证自动保存至同目录 `p2p-config.json`，以后双击即可自动连接组网。

Windows 客户端在系统托盘运行。右键图标可勾选或取消「开机自启」「自动连接」「自动更新」，也可通过「关闭连接」子菜单指定断开或恢复某台电脑或所有电脑的连接，或打开日志目录、重新打洞、立即检查更新与退出。服务端 Web 控制台同样支持在顶部「关闭连接」菜单或设备详情中按设备/全网断开与恢复连接，并可为每台客户端设置「双向」「连接端」或「被连接端」角色。开启自动更新后，启动时及运行期间每 30 分钟检查一次，发现新版会自动下载、校验并重启客户端。设置保存在程序同目录的 `p2p-peer-settings.json`，开机自启使用当前用户的注册表项，无需管理员权限。取消自动连接会立即断开当前连接。`p2p-peer.log` 位于程序同目录，每次启动都会重新写入。

### Android（ARM64）

已绑定设备打开 MeshLink 时会自动检查并下载更新，安装由 Android 系统确认。服务以前台服务方式保持 P2P 信令、UDP 打洞和端口转发；连接中断后会自动恢复，开机或应用升级后也会在已绑定且未主动停止时重新启动。

如果手机退后台后断开，请打开 MeshLink 的「后台设置」，分别允许「关闭电池优化」和「系统自启动」。ColorOS、OriginOS、HyperOS、MagicOS 等系统还需在最近任务中锁定 MeshLink，并在系统设置中允许后台运行。仅开启应用内的“自动连接”不能绕过厂商系统的冻结策略。

发布新版时，GitHub Actions 需要使用和上一版相同的发布签名，并递增 `versionCode`。

### Linux（x86_64 / ARM64）

```bash
chmod +x p2p-peer
# 方式一：终端获取 8 位授权码，在任意浏览器控制台批准
./p2p-peer -server https://p2p.example.com

# 方式二：无浏览器环境直接命令行登录绑定（仅首次需要）
./p2p-peer -server https://p2p.example.com -user admin -pass "your-password"
```

### 自定义本机暴露端口

客户端启动时读取同目录的 `p2p-config.json`（也可用 `-expose` 覆盖）：

```json
{
  "server": "https://p2p.example.com",
  "auto_map": true,
  "expose": [
    { "name": "ssh", "target": "127.0.0.1:22" },
    { "name": "rdp", "target": "127.0.0.1:3389" }
  ]
}
```

### 直连候选说明

客户端会为 IPv4 和 IPv6 分别维护 UDP/QUIC socket，并为每个地址族生成多维候选。活动物理网卡上的私网 IPv4 优先级最高，同一局域网内的设备会直接尝试这些地址，从而绕过家用路由器的 NAT 回环限制。全局 IPv6 使用独立的 UDP/QUIC socket，随后尝试 STUN 学到的公网映射地址。候选包使用账号密钥校验，最终以 QUIC mTLS 握手确认路径。

链路本地 IPv6（`fe80::/10`）需要接口作用域，当前版本不发布这类地址。Docker 网桥、常见虚拟机网卡和容器接口也会从候选列表中过滤。IPv6 防火墙可能拦截 UDP，候选检查失败后会自动尝试其他路径，最终回退到 443 WSS。

## 本地开发与测试

```bash
make test
make build SERVER_URL=https://p2p.example.com
```

## License

[MIT](./LICENSE)
