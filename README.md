# NetRouteGuard v2.3

A lightweight, native Windows desktop utility written in Rust (`eframe`/`egui`) featuring **Apple SF Symbols–style vector icons, a macOS squircle app icon, and a Xiaomi HyperOS–inspired 5-page Control Center & Settings experience** to manage network routes, proxy settings, per-app isolation, and live TCP connections in plain language.

> 中文详细使用说明请查看：[使用说明.md](./使用说明.md)

## What's New in v2.3

- **Live Traffic Destination & Smart Route Recommendations**:
  - Every active TCP connection and grouped app card now classifies and shows **Traffic Destinations** (`中国大陆`, `海外/非大陆`, `内网/局域网`, `经本机代理`) plus background **Reverse DNS (PTR)** hostnames and an expandable per-app connection drawer.
  - Added destination-based route recommendations (`推荐直连`, `推荐走代理`, `代理软件本身`), **default Direct registration for Mainland China traffic** (`大陆默认直连`), and 1-click **`一键大陆应用设直连`**.
- **Maximized Window & Sidebar Layout Fixes**:
  - Fixed sidebar bottom status card vertical stretching, eliminated nested `ScrollArea` height clipping so maximized windows expand lists cleanly, and removed duplicate `+` button prefixes.

## What's New in v2.2

- **Instant App Route Switching in Live Activity**:
  - Added **切换即重启 (Auto-restart on switch)** toggle: clicking「直连并重启」/「代理并重启」on a running app automatically closes the entire process tree (`taskkill /F /T`), waits cleanly for lock release, syncs companion domestic domains (for QQ/WeChat/DingTalk/Feishu/etc.), and relaunches the app under isolated direct/proxy settings.
  - Added live status badges (`已生效: 直连` / `已生效: 代理` / `已设直连 · 待重启`) and a 1-click **重启生效** button.

## What's New in v2.1

- **Ping-Free Domestic/Overseas Detection Engine**
  - **Does not rely on ICMP Ping**: uses real IPv4 DNS resolution + offline APNIC Mainland China IPv4 CIDR lookup (`< 1 ms`) + `.cn` TLD recognition + **TCPing (`443`/`80` port handshake)** so servers that block Ping are classified accurately and show real HTTPS/HTTP latency.
  - **Anti-Fake-IP Bypass**: automatically detects Clash/Mihomo TUN Fake-IPs (`198.18.0.0/15`) and resolves real A records over UDP DNS (`223.5.5.5` / `119.29.29.29`).
  - **Wildcard & LAN Pattern Support**: accurately classifies wildcard rules (`*.baidu.com`, `192.168.*`, `*.local`) and runs batch rule checks concurrently.

## Features (v2.0+)

- **总览 (Overview)**: Live health banner, 3 Xiaomi HyperOS Control Center big toggle tiles (`系统代理`, `开发工具代理`, `分流规则同步`), and a visual 3-step website route checker.
- **网站分流 (Websites)**: Pill filters, search bar, 1-click preset packs (`内网/NAS直连`, `常用国内直连`, `常见海外代理`), auto-sync toggle, and batch Ping-free geo classification.
- **应用分流 (Apps)**: Native `.exe` file picker, live running badges, background restart/shortcut generation, and auto-scanned local apps list.
- **实时连接 (Activity)**: Human-readable **Grouped by App** view with proxy/direct ratio bars and 1-click app policy assignment, plus a detailed TCP connection table.
- **高级与备份 (Settings)**: Parallel **Local Proxy Port Auto-Detector**, Windows WinINET & user environment variable management, interactive **Backup Snapshot Restore**, Light/Dark mode switch, and a Beginner Guide modal.

## Build from Source (Windows)

```powershell
cargo build --release
```

## License

[MIT](./LICENSE)
