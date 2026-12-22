# NetRouteGuard v4.0 Embedded Mihomo Implementation Plan

> **For agentic workers:** Follow task-by-task cleanly. Because the user explicitly requested **"代码修改后不要编译，等我确认后编译"**, DO NOT execute `cargo build`, `cargo check`, `cargo test`, or `ISCC.exe` during implementation — write all code and unit tests cleanly, verify imports/types by reading crate sources and diffs, and stop for user confirmation before compiling.

**Goal:** Turn NetRouteGuard into a self-contained v4.0 Windows desktop proxy client with an embedded Mihomo core, full subscription & node management, Win32 system tray icon (close-to-tray + full exit), default-on elevated autostart (toggleable in Settings), and an Inno Setup 6 installer.

**Architecture:** NetRouteGuard separates writable user state into `%APPDATA%\NetRouteGuard\` (with automatic legacy migration and manual folder import), manages its own copied `mihomo.exe` inside a Windows Job Object on an isolated named pipe and port (`7892` default), stores subscription URLs DPAPI-encrypted in `secrets.dpapi.json` (excluded from `loncoo.com` E2EE sync), runs a dedicated Win32 hidden-window tray thread (`Shell_NotifyIconW`) that stays responsive when the `eframe` window is hidden, and packages via `installer/NetRouteGuard.iss` with `RunLevel=Highest` Task Scheduler autostart (`NetRouteGuard_AutoStart`).

**Tech Stack:** Rust 1.100.1 (`x86_64-pc-windows-gnu`), `eframe`/`egui` 0.29, `windows-sys` 0.59, `serde`/`serde_json`/`serde_yaml_ng`, built-in `curl.exe` & `schtasks.exe` & `powershell.exe`, Inno Setup 6.

**Spec:** [2026-12-22-embedded-mihomo-v4-design.md](file:///E:/Auto/AI%20Data/github/NetRouteGuard/docs/superpowers/specs/2026-12-22-embedded-mihomo-v4-design.md)

## Global Constraints
- **DO NOT compile or run tests** until the user explicitly confirms (`代码修改后不要编译，等我确认后编译`).
- Keep `x86_64-pc-windows-gnu` compatibility; do not add OpenSSL/CMake/heavy GUI crates.
- All HTTP downloads use Windows `curl.exe` with `-K -` stdin config so tokens/URLs never appear in process arguments.
- Default autostart (`NetRouteGuard_AutoStart`) is **ON** (`RunLevel=Highest` Task Scheduler task with `--start-hidden`), and **toggleable OFF/ON in Settings / About**.
- Writable data lives exclusively in `%APPDATA%\NetRouteGuard\` (or `NETROUTEGUARD_DATA_DIR` override for tests); never write next to exe in `Program Files`.
- Subscriptions (`index.json`, YAML, `selected_nodes`, encrypted URLs) remain strictly local-only and excluded from `loncoo.com` `SyncPayload` (v3 compatibility preserved).
- Version bumped to `4.0.0` in `Cargo.toml` and `installer/NetRouteGuard.iss`.
- Do not touch the user's running external Clash Verge files or registry state during editing.

## Review Focus
1. **Window hidden to tray (`Visible(false)`)**: Closing with `X` must cancel close and hide to tray without stopping Mihomo; double-clicking the desktop icon must wake the hidden window instead of exiting silently.
2. **Legacy portable migration & DPAPI secrets**: Installed exe runs from `Program Files` where no old `rules_v3.json` exists; manual "从旧版目录导入数据" must copy `rules_v3.json`, `geo_cache.json`, `secrets.dpapi.json`, and `backups\cloud_cache.enc.json` without deleting source files or failing on missing optional files.
3. **Subscription URL privacy & malformed YAML**: `subscription-userinfo` / Base64 `profile-title` must parse safely; invalid YAML or >8 MiB response must never overwrite an existing good subscription file; URLs stay in `secrets.dpapi.json` (`sub_url:<uid>`).
4. **Port & external Clash Verge conflict**: Default mixed port `7892` avoids Clash Verge's `7897`; if `7892` is occupied, probe upward cleanly; named pipe `\\.\pipe\netrouteguard-mihomo-<hash>` is completely isolated from `verge-mihomo-*`.
5. **UAC handoff & clean full exit**: Launching with `--elevated-handoff --enable-tun` must wait for the old non-elevated instance to release the single-instance mutex; full exit stops Mihomo (plus Job Object kill-on-close guarantee), disables System Proxy when `auto_off_on_exit` is enabled, removes the tray icon, and persists desired `last_system_proxy_enabled` / `last_tun_enabled`.

---

### Task 1: Dependencies, Version, Data Directory Separation & Autostart Helpers
**Files:**
- Modify: `Cargo.toml`
- Modify: `src/core.rs` (`APP_VERSION`, `data_dir`/`base_dir`, legacy migration, `RemoteVersionInfo` optional installer fields, `is_installed_mode`, Task Scheduler autostart helpers, CLI folder picker)
- Modify: `src/config_v3.rs` (add `CoreConfig`, `autostart_enabled`, `proxy_bypass`, `proxy_guard`, `last_system_proxy_enabled`, `last_tun_enabled`, `mode`, `tun_stack`)
- Modify: `src/sync.rs` (update `ConfigV3` test literal)

### Task 2: Single-Instance Hidden Wake-Up & Elevated Handoff
**Files:**
- Modify: `src/single_instance.rs` (remove `IsWindowVisible` filter so hidden-to-tray windows can be restored with `SW_SHOW` + `SW_RESTORE` + `SetForegroundWindow`, add `acquire_with_wait` for `--elevated-handoff`, support `WM_APP_NRG_SHOW` wake message & `NRG_TRAY_HWND` class lookup)

### Task 3: Embedded Mihomo Core Engine (`src/core_engine.rs`)
**Files:**
- Create: `src/core_engine.rs`
- Register in `src/main.rs`
- Responsibilities:
  - Copy/locate `mihomo.exe` and Geo data (`geoip.dat`, `geosite.dat`, `Country.mmdb`, `ASN.mmdb`) into `%APPDATA%\NetRouteGuard\core\`
  - Pinned `MetaCubeX/mihomo` `windows-amd64-compatible` release download with SHA-256 verification, custom mirror prefix, and local `.exe`/`.zip` import
  - Isolated named pipe `\\.\pipe\netrouteguard-mihomo-<user-hash>` and port conflict probe starting at `7892`
  - `build_runtime_config()` merging active subscription YAML + NetRouteGuard `mixed-port`, `external-controller-pipe`, `mode`, `tun`, `dns` fallback, `sniffer`, and managed `rules:` block (including `NetRouteGuard.exe` / `mihomo.exe` `DIRECT` anti-loop guardrails)
  - `mihomo.exe -t` config validation before overwriting `runtime.yaml`
  - Spawn `mihomo.exe` bound to a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), stdout/stderr log rotation (5 MB max in `logs\core.log`), watchdog crash restart with backoff (2s/5s/15s, max 3 retries)
  - Unit tests for YAML runtime synthesis, port probing, and log rotation

### Task 4: Subscriptions & Clash Verge Migration (`src/subscriptions.rs`)
**Files:**
- Create: `src/subscriptions.rs`
- Responsibilities:
  - `SubscriptionItem`, `SubscriptionUsage`, `SubscriptionStore` stored in `%APPDATA%\NetRouteGuard\subscriptions\index.json` + `<uid>.yaml`
  - Real remote URL stored DPAPI-encrypted in `secrets.dpapi.json` under `sub_url:<uid>`
  - `curl.exe -sSL -D <hdr> -o <body> -K -` fetcher with 8 MiB hard limit, proxy fallback `--proxy http://127.0.0.1:<port>`, `subscription-userinfo`, `profile-title` (including `base64:`), `content-disposition`, and `profile-update-interval` parsing
  - Strict YAML validation (`proxies` or `proxy-providers` required) before replacing old file
  - `import_local_yaml()` and `migrate_from_clash_verge()` (read-only import of Clash Verge `profiles.yaml` + YAML files + `selected` nodes + usage + URL deduplication)
  - Unit tests for header parsing, YAML validation, and Clash Verge migration parsing

### Task 5: Mihomo Client API Extensions (`src/mihomo.rs`)
**Files:**
- Modify: `src/mihomo.rs`
- Responsibilities:
  - Switch `mihomo_request` to target NetRouteGuard's own isolated pipe (with optional external Clash Verge running detection helper `is_external_clash_verge_running()`)
  - Add `ProxyGroupInfo`, `ProxyNodeInfo`, `ProxySnapshot`, `fetch_proxies()`, `select_proxy(group, node)`, `test_proxy_delay(name, test_url, timeout_ms)`, `set_mode(mode)`
  - Add URL percent-encoding helper (handles Chinese + emoji group/node names safely)
  - Add `set_system_proxy_with_port(enable, port, bypass)` and `apply_tun_toggle(enable)` reading back actual state
  - Remove external Clash Verge restart/kill sync logic from runtime toggles (keep read-only `clash_verge_dir()` helper for migration)
  - Unit tests for URL encoding and `/proxies` JSON parsing

### Task 6: Win32 Native System Tray Thread (`src/tray.rs`)
**Files:**
- Create: `src/tray.rs`
- Responsibilities:
  - Dedicated Win32 background thread with hidden message window (class `NetRouteGuardTrayWnd`) receiving `TaskbarCreated`, `WM_APP_TRAY`, `WM_APP_NRG_SHOW`, and menu commands
  - Programmatic 32×32 ARGB `HICON` generation from embedded `icon.png` (normal / system-proxy / TUN state dot)
  - Left-click / double-click sends `TrayAction::ShowWindow` (and directly restores hidden `eframe` HWND)
  - Right-click native popup menu matching Clash Verge:
    - 打开主界面
    - ✓ 系统代理 / ✓ TUN 模式
    - 代理模式 submenu（规则 / 全局 / 直连）
    - 切换订阅 submenu（all subscriptions with active checkmark）
    - 重启内核
    - 完全退出
  - Clean `Shell_NotifyIconW(NIM_DELETE)` on exit

### Task 7: Main Application Integration & UI (`src/main.rs`)
**Files:**
- Modify: `src/main.rs`
- Responsibilities:
  - CLI flags: `--start-hidden`, `--enable-tun`, `--elevated-handoff`
  - Intercept `viewport().close_requested()` to `CancelClose` + `Visible(false)` unless `self.quitting`
  - Full exit (`TrayAction::Quit`) stops Mihomo cleanly, shuts down tray icon, clears System Proxy if `auto_off_on_exit` is `true`, and preserves `last_system_proxy_enabled` / `last_tun_enabled`
  - UAC elevation handoff (`ShellExecuteW` `runas` with `--enable-tun --elevated-handoff`) when non-admin user requests TUN
  - Background scheduler thread (runs even when window is hidden): subscription auto-update every 60s + optional Proxy Guard every 30s
  - Add **`节点代理`** tab (mode segmented control, proxy group cards, node switching, delay test) and **`订阅管理`** tab (add URL, import local YAML, Clash Verge 1-click migrate, usage bar, expire date, switch/update/delete)
  - Update **`策略映射`** tab to use NetRouteGuard's own `SubscriptionStore`
  - Update **`关于与更新`** tab with Settings card: **开机自启动** (default ON, toggleable OFF/ON via `schtasks`), **代理端口 & 绕过列表**, **Proxy Guard**, **内核管理 & 下载/导入**, **从旧版目录导入数据**, **打开数据目录 / 日志**
  - Update sidebar footer card to show embedded Mihomo status/version/port, mode switcher, linked/independent `TUN` & `系统代理` switches, and `退出时关闭代理`

### Task 8: Inno Setup 6 Installer & Build Script (`installer/NetRouteGuard.iss`, `installer/build_installer.ps1`)
**Files:**
- Create: `installer/NetRouteGuard.iss`
- Create: `installer/build_installer.ps1`
- Responsibilities:
  - `x64compatible`, Chinese UI, installs to `{autopf}\NetRouteGuard`
  - Optional `core\*` bundling if present at packaging time
  - Start Menu shortcut, optional Desktop icon (default checked), optional Autostart `RunLevel=Highest` scheduled task `NetRouteGuard_AutoStart` with `--start-hidden` (**default checked**)
  - Graceful stop before upgrade, remove scheduled task & stop app on uninstall, prompt whether to keep `%APPDATA%\NetRouteGuard\`
  - Build script checks `cargo test`, `cargo build --release`, and `ISCC.exe` (not executed until user approves compiling)
