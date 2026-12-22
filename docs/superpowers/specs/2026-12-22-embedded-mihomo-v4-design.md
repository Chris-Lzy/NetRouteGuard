# NetRouteGuard v4.0 设计文档：内嵌 Mihomo 内核、订阅管理、系统托盘与安装版分发

日期：2026-12-22  
状态：已批准（按用户要求：默认开启自启动且在设置内可关闭；代码修改后先不编译，待用户确认后再编译）

## 1. 背景与目标

### 为什么做这次升级
NetRouteGuard v3.x 依赖外部运行的 Clash Verge Rev（2.6.0）：
- NetRouteGuard 修改 Windows 注册表和 Mihomo 命名管道，但 Clash Verge Rev 没有公开 CLI、深链开关或 `verge.yaml` 热监听，导致两端系统代理与 TUN 开关长期失步。
- 即便采用“杀掉并重启 Clash Verge GUI”的变通同步，依然存在双份状态源、闪烁打断和体验割裂的问题。
- 用户希望 NetRouteGuard 彻底自包含：直接内置代理内核，原生支持**系统代理、TUN、订阅管理**，采用**安装版分发**，并提供类似 Clash Verge 的**系统托盘图标**（关闭窗口仅隐藏到托盘，托盘菜单支持**完全退出**）。

### 核心目标
1. **单一真相源**：NetRouteGuard 直接启动并托管 Mihomo 内核（与 Clash Verge 相同的内核，本机已存在 `verge-mihomo.exe v1.19.35`），系统代理、TUN、代理模式、订阅、规则与实时流量对比全部归 NetRouteGuard 唯一管理。
2. **完整订阅与节点能力**：支持远程 URL 订阅导入、本地 YAML 导入、定时/手动更新、流量与到期时间解析、订阅切换、策略组节点切换与延迟测速，并提供**一键从 Clash Verge 迁移现有订阅与已选节点**。
3. **系统托盘与防误关**：窗口关闭按钮（`X`）只隐藏窗口到系统托盘，代理和内核继续在后台运行；托盘左键唤起窗口，右键提供完整的快捷菜单与「完全退出」。
4. **安装版分发与目录隔离**：提供 Windows 安装包（Inno Setup 6），安装至 `Program Files` 并注册开始菜单、桌面快捷方式（可选）、开机自启（可选）与卸载项；所有可写配置/缓存/密钥/订阅严格存储在 `%APPDATA%\NetRouteGuard\`，并自动迁移旧版便携目录数据。
5. **平滑兼容原有功能**：完整保留 v3.2 的双 Dock 流量对比、分流规则、策略槽位映射、`loncoo.com` E2EE 云同步、小米 MiMo 大模型分析、深浅色主题与单实例保护。

### 非目标（本期不做）
- 不开发独立的 Windows 特权后台服务（类似 `clash-verge-service` 的常驻 SYSTEM 服务）。本期 TUN 模式采用**按需 UAC 提权重启 NetRouteGuard** 实现。
- 不嵌入或强耦合 Clash Verge 的 Tauri/React GUI 窗口，也不再写入外部 Clash Verge 的 `verge.yaml` / `clash-verge.yaml`（仅提供**只读导入迁移**）。
- 不支持 macOS / Linux（保持 Windows 专属桌面应用）。
- 不内置复杂 JS 扩展脚本引擎（本期仅保留 YAML 订阅解析 + NetRouteGuard 内置规则注入 + 策略槽位映射）。

### 反目标（什么情况算失败）
- 关闭窗口 `X` 导致进程退出或断网。
- 托盘图标在 `explorer.exe` 重启后消失，或完全退出后残留 `mihomo.exe` 孤儿进程 / 残留死系统代理导致用户无法上网。
- 安装到 `C:\Program Files\NetRouteGuard\` 后因无写权限导致配置保存、订阅更新、DPAPI 密钥或日志报错。
- 默认启动时与用户尚未卸载的 Clash Verge 冲突（抢同一端口或同一命名管道）。
- 在仓库或日志中明文泄露订阅 URL token、API Key 或同步密码。

## 2. 约束与环境事实
- 工具链：`rustc 1.100.1` / `cargo 1.100.1`，`build.rs` 调用 `windres`（GNU 目标 `x86_64-pc-windows-gnu`），应尽量避免引入需要 CMake/OpenSSL 编译的重型 crate。
- 现有 HTTP 方式：项目统一使用 Windows 自带 `curl.exe`（通过 stdin `-K -` 传递配置/请求头，避免命令行泄露凭据）。
- 本机安装工具：当前未安装 `ISCC.exe` / `makensis` / `wix`，但 `winget` 可用（构建安装包阶段需通过 `winget` 安装 Inno Setup 6）。
- 权限约束：Windows Wintun 创建/路由 TUN 网卡需要管理员权限；普通用户权限可运行 Mihomo 混合端口 + WinINet 系统代理。
- 现有 `eframe` 0.29 限制：主窗口隐藏（`Visible(false)`）后 `eframe::App::update` 可能停止高频回调，因此系统托盘消息循环、内核看门狗与订阅定时更新不能依赖 egui 帧循环。
- 既有数据：当前工作目录存在 `rules_v3.json`、`geo_cache.json`、`secrets.dpapi.json`；本机 `C:\Program Files\Clash Verge\` 存在 `verge-mihomo.exe`（约 61 MB）及 `Country.mmdb`、`ASN.mmdb`、`geoip.dat`、`geosite.dat`（约 38 MB）。

## 3. 架构方案对比

| 方案 | 做法 | 权衡 | 结论 |
|---|---|---|---|
| **方案 A（已选）** | NetRouteGuard 原生托管 Mihomo 内核 + Win32 原生托盘 + Inno Setup 安装包 | 工程量较大（v4.0 大版本），但彻底消除双进程/双配置源失步，所有功能原生统一 | **采用** |
| 方案 B | 把 Clash Verge 窗口 `SetParent` 嵌入 egui | 仍是两个独立进程，DPI 缩放/焦点/托盘/状态打架均无法解决 | 放弃 |
| 方案 C | 依赖 `clash-verge-service`，只替换 Clash Verge 前端 | 强耦合私有服务协议，Clash Verge 升级或卸载即失效 | 放弃 |

**用户已确认的核心选型**：
- 采用**方案 A**。
- 内核与 Geo 数据：**优先自动复用本机已有的 `verge-mihomo.exe` 与 Geo 数据文件，缺失时支持一键从官方 GitHub Release 下载到用户数据目录**（避免仓库与安装包膨胀到 100 MB+；同时若安装目录旁放置了内核文件也自动识别）。
- TUN 权限：普通启动可直接使用系统代理；开启 TUN 时若当前非管理员，引导/一键通过 UAC `runas` 提权重启 NetRouteGuard（携带 `--enable-tun` 自动拉起 TUN）。
- 分发形式：**安装包（Inno Setup 6）**，支持**系统托盘图标**、**关闭窗口隐藏不退出**、**托盘右键完全退出**。

## 4. 模块与核心设计

### 4.1 用户数据目录与旧版迁移（`src/core.rs`）
- `data_dir()`（兼容保留 `base_dir()` 别名或统一迁移调用点）：
  1. 若环境变量 `NETROUTEGUARD_DATA_DIR` 存在，优先使用（便于单元/集成测试隔离）。
  2. 否则使用 `%APPDATA%\NetRouteGuard\`。
- 子目录布局：
  - `rules_v3.json`、`secrets.dpapi.json`、`geo_cache.json`
  - `backups\`、`logs\`（含 `core.log`、`app.log`）
  - `core\`（按需下载的 `mihomo.exe` 及 Geo 数据：`geoip.dat`、`geosite.dat`、`Country.mmdb`、`ASN.mmdb`）
  - `subscriptions\`（`index.json` 元数据 + `<uid>.yaml` 订阅原文，订阅 URL 经 DPAPI 加密存放在 `secrets.dpapi.json`）
  - `runtime\runtime.yaml`（NetRouteGuard 合成并交给 Mihomo 加载的唯一运行态配置）
- **首次启动自动迁移与手动导入**：
  - 若 `%APPDATA%\NetRouteGuard\rules_v3.json` 不存在，而 exe 所在目录存在旧版 `rules_v3.json` / `geo_cache.json` / `secrets.dpapi.json` / `backups\cloud_cache.enc.json`，自动复制（不删除原文件）到新目录。
  - **（工程默认）** 由于安装版位于 `C:\Program Files\NetRouteGuard\`（不包含旧便携版数据），首次启动引导与「关于与更新」页面额外提供**「从旧版目录导入数据」**按钮，允许选择旧便携版文件夹一次性导入 `rules_v3.json`、`geo_cache.json`、`secrets.dpapi.json` 与 `backups\cloud_cache.enc.json`。

### 4.2 内嵌 Mihomo 内核托管（`src/core_engine.rs`）
- **内核定位与准备策略（工程默认：复制而非原地运行）**：
  1. 用户自定义路径（配置项 `core.custom_path`）
  2. `%APPDATA%\NetRouteGuard\core\mihomo.exe`（首选运行路径）
  3. 安装目录 `%ProgramFiles%\NetRouteGuard\core\mihomo.exe`（预置场景）
  4. 首次缺失时，若检测到本机 Clash Verge 安装目录 `C:\Program Files\Clash Verge\verge-mihomo.exe` 或 `%LOCALAPPDATA%\Programs\Clash Verge\verge-mihomo.exe`（或 `PATH` 中的 `mihomo.exe`），**将其复制到 `%APPDATA%\NetRouteGuard\core\mihomo.exe`** 后再运行，避免锁住 Clash Verge 文件或以后卸载 Clash Verge 导致失效。
  5. 若本机均不存在，提供一键下载**固定版本的 `MetaCubeX/mihomo` `windows-amd64-compatible` 发布包并做 SHA-256 校验**（使用 PowerShell `Expand-Archive` 解压），同时支持自定义镜像前缀及**手动导入本地 `.exe` / `.zip`**，解决无代理环境下无法直连 GitHub 的问题。
- **Geo 数据准备**：优先从 `%APPDATA%\NetRouteGuard\core\` 使用；缺失时若本机 Clash Verge 目录（`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\` 或 `C:\Program Files\Clash Verge\resources\`）存在对应文件，首次自动复制到 `%APPDATA%\NetRouteGuard\core\`；仍缺失则随固定版本源一键下载并校验（支持自定义镜像前缀与手动本地导入）。
- **与外部 Clash Verge 零冲突**：
  - 独立命名管道：`\\.\pipe\netrouteguard-mihomo-<sid-or-user-hash>`（随机/固定隔离于 `verge-mihomo-*`）。
  - 独立默认混合端口：默认 **`7892`**（可配置；启动前检测端口占用，若 Clash Verge 仍在占 `7897` 则完全不冲突；若 `7892` 也被占用则自动递增探测空闲端口或提示）。
  - 不使用公网 TCP 控制口（`external-controller: ''`），仅开启命名管道控制（`external-controller-pipe`），避免暴露本机端口与密钥泄露风险。
  - 若检测到外部 Clash Verge 仍在运行且已开启 TUN 或系统代理，在界面顶部给出友好提示（建议关闭外部 Clash Verge 以免双 TUN 路由冲突）。
- **进程生命周期**：
  - 使用 `Command::new(core_exe).args(["-d", data_core_dir, "-f", runtime_yaml]).creation_flags(CREATE_NO_WINDOW)` 启动并持有 `Child` 句柄，同时绑定 Windows **Job Object**（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），保证即使主程序异常崩溃也绝不残留孤儿 `mihomo.exe`。
  - 启动后轮询命名管道 `GET /version` 就绪；stdout/stderr 重定向到 `%APPDATA%\NetRouteGuard\logs\core.log`（超 5 MB 自动轮转保留 1 份旧日志）。
  - 崩溃监控：看门狗线程检测到非预期退出时记录日志并自动重启（带退避：2s / 5s / 15s，连续失败 3 次停止自动重试并弹托盘/界面告警）。
  - 配置变更时优先调用 `PUT /configs?force=true` 热重载；涉及核心路径/管道/权限变动时执行平滑重启。
- **运行态 YAML 合成**（`build_runtime_config`）：
  - 基于当前激活订阅的 YAML 为底稿，强制覆盖/注入 NetRouteGuard 托管字段：
    - `mixed-port`、`allow-lan`、`ipv6`、`mode`（`rule` / `global` / `direct`）、`log-level`
    - `external-controller: ''`、`external-controller-pipe: <nrg_pipe>`
    - `tun:`（`enable`、`stack` 默认 `mixed` 或 `system`、`auto-route: true`、`auto-detect-interface: true`、`strict-route: false`、`dns-hijack: [any:53]`、`mtu: 1500`）
    - `dns:`（仅当订阅未包含完整 `dns:` 时注入默认可靠 fake-ip DNS 配置；包含则尊重订阅配置并确保 `fake-ip-filter` 包含局域网/回环域名）
    - `sniffer:`（开启 TLS/HTTP/QUIC 域名嗅探以提升流量对比准确度）
    - `rules:` 顶部注入 NetRouteGuard 托管规则块（防回环护栏 + 进程自身 `DIRECT` + `NetRouteGuard.exe` / `mihomo.exe` `DIRECT` + 用户启用的规则，并按当前订阅 `policy_slots` 映射目标代理组）。
  - 启动/重载前执行临时文件校验（`mihomo.exe -t -d <dir> -f <check.yaml>`），校验失败绝不覆盖当前正在工作的 `runtime.yaml`，并向 UI 返回可读错误。

### 4.3 订阅管理与 Clash Verge 一键迁移（`src/subscriptions.rs`）
- **数据结构**：
  - `SubscriptionItem`：`uid`、`name`、`kind`（`remote` / `local`）、`file`、`update_interval_mins`（默认 `1440`，`0` 表示仅手动）、`auto_update`、`last_updated_ts`、`usage`（`upload`、`download`、`total`、`expire`）、`selected_nodes: BTreeMap<String, String>`（记录该订阅下各策略组的已选节点）、`last_error`、`has_remote_url`（真实 URL 加密存放在 `secrets.dpapi.json`，key 为 `sub_url:<uid>`）。
- **下载与解析**：
  - 使用 `curl.exe -sSL -D <hdr> -o <body> -K -`（stdin 传递 URL 与 `User-Agent: clash.meta/v1.19.35 NetRouteGuard/4.0`），单次响应硬上限 **8 MiB**。
  - 若直连拉取失败且内置 Mihomo 混合端口正在运行，自动使用 `--proxy http://127.0.0.1:<mixed_port>` 重试一次。
  - 解析响应头：
    - `subscription-userinfo`: 提取 `upload`、`download`、`total`、`expire`。
    - `profile-title`（支持 Base64 编码的 `base64:...`）/ `content-disposition`: 未手动命名时自动填充订阅名。
    - `profile-update-interval`: 若响应头给出小时数且用户未自定义，同步更新周期。
  - YAML 校验：必须解析成功且包含 `proxies` 或 `proxy-providers` 段落，否则拒绝覆盖旧订阅文件并保留错误提示。
- **后台自动更新**：由独立后台线程每 60 秒检查一次到期订阅（不依赖 egui 窗口是否可见）。
- **云同步范围（用户已确认）**：
  - 订阅元数据（`index.json`）、订阅 YAML、节点选择记录（`selected_nodes`）以及 DPAPI 加密的订阅 URL **仅存本机，不加入 `loncoo.com` 云同步**。
  - `SyncPayload` 保持现有 v3 结构（继续同步 `policy_slots`、`rules` 与 `sync_all_subs`），保证凭据隔离与旧客户端兼容。
- **Clash Verge 一键迁移**：
  - 只读读取 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles.yaml` 与对应 `profiles\<file>`。
  - 导入所有 `remote` / `local` 订阅（复制 YAML 到 `%APPDATA%\NetRouteGuard\subscriptions\`，远程 URL 加密写入 `secrets.dpapi.json`，保留名称、流量/到期 `extra`、自动更新周期、`selected` 节点映射与当前激活项）。
  - 自动去重（按 URL 或同名+文件内容哈希跳过已导入项），迁移后触发 `ensure_default_mappings` 对齐策略槽位。

### 4.4 代理组与节点切换（`src/mihomo.rs` 扩展）
- 新增接口（均走 NetRouteGuard 独占命名管道）：
  - `fetch_proxies() -> Result<ProxySnapshot, String>`：读取 `GET /proxies`，提取所有代理组（`Selector`、`URLTest`、`Fallback`、`LoadBalance`）及节点延迟历史。
  - `select_proxy(group: &str, node: &str) -> Result<(), String>`：`PUT /proxies/{url_encoded_group}` JSON `{"name": node}`，并持久化到当前订阅的 `selected_nodes`，内核启动/切换订阅/重载后自动恢复各组已选节点。
  - `test_proxy_delay(name: &str, test_url: &str, timeout_ms: u32) -> Result<u32, String>`：`GET /proxies/{url_encoded_name}/delay?timeout=...&url=...`。
  - `set_mode(mode: &str) -> Result<(), String>`：`PATCH /configs` JSON `{"mode":"rule"|"global"|"direct"}`（同步保存到配置）。
- 保留并改造原有 `fetch_status`、`fetch_connections`、`close_connections`、`build_traffic_compare`，全部只连接 **NetRouteGuard 自己的 Mihomo 命名管道**（彻底移除对外部 Clash Verge 路径/管道/重启逻辑的依赖）。

### 4.5 系统代理与 TUN 控制
- **系统代理**：
  - 由 NetRouteGuard 直接维护 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable`、`ProxyServer`、`ProxyOverride`）+ `InternetSetOptionW` 刷新。
  - 开启时写入 `127.0.0.1:<mixed_port>`，支持自定义绕过列表（默认包含局域网、`localhost`、`<local>`）。
  - 启动时若系统代理开关原本为 `false` 但注册表仍残留指向 NetRouteGuard 端口的开启状态（例如上次断电），给出提示或按设置恢复。
  - **可选 Proxy Guard**：开启后每 30s 核查一次，防止系统/其他软件意外清掉代理（默认关）。
- **启动恢复与开机自启（用户已确认）**：
  - 持久化 `last_system_proxy_enabled`、`last_tun_enabled`（与 `auto_off_on_exit` 区分：完全退出时按 `auto_off_on_exit` 清理系统代理/TUN，但记住用户期望的开关意图用于下次正常启动/开机自启恢复）。
  - 正常启动且已有激活订阅时：自动拉起内嵌 Mihomo 内核，并恢复上次的系统代理状态；若已是管理员权限且上次开启过 TUN（或携带 `--enable-tun`），同步自动开启 TUN。
  - **开机自启默认开启（用户已确认）**：采用 Windows 计划任务（`RunLevel=Highest`），任务名 `NetRouteGuard_AutoStart`，以当前用户登录触发并携带 `--start-hidden`，静默进入系统托盘且**可无 UAC 弹窗直接恢复 TUN 模式**。安装包默认勾选开机自启；应用内设置页（及「关于与更新」启动设置区）提供「开机自启动」开关，关闭时立即通过 `schtasks /Delete` 删除该计划任务，开启时重新创建。
  - 若手动关闭开机自启或卸载软件，自动移除该计划任务。
- **TUN 模式与 UAC 提权**：
  - 若当前已是管理员（`core::is_admin() == true`）：直接更新配置并通过 `PATCH /configs {"tun":{"enable":...}}`（失败则重载内核）切换并回读校验。
  - 若当前非管理员且用户请求开启 TUN：弹出简洁确认框（或在托盘操作时弹出系统 UAC 提示），通过 `ShellExecuteW(..., "runas", current_exe, "--enable-tun --elevated-handoff", ...)` 启动提权实例；旧普通实例先释放单实例互斥锁、停止自己的 Mihomo、隐藏/退出，新提权实例接管互斥锁并自动开启 TUN（以及延续原有系统代理状态）。
  - 命令行支持：`--enable-tun`、`--start-hidden`（开机自启时静默启动至托盘）、`--elevated-handoff`（等待旧实例最多 5 秒释放互斥锁）。

### 4.6 系统托盘图标与防关闭退出（`src/tray.rs`）
- **独立 Win32 消息线程**：
  - 使用 `windows_sys`（`CreateWindowExW` 创建隐藏消息窗口 + `Shell_NotifyIconW` + `CreatePopupMenu` / `TrackPopupMenuEx` + `GetMessageW` 循环），不引入重型第三方托盘 crate，完全适配 `x86_64-pc-windows-gnu` 且在主窗口隐藏后依然毫秒级响应。
  - 注册 `TaskbarCreated` 窗口消息：若 `explorer.exe` 重启导致托盘重建，自动重新注册图标。
- **动态图标与 Tooltip**：
  - 预生成 3 枚状态图标（普通/直连灰蓝、系统代理开启蓝绿、TUN 开启鲜绿徽标，基于内置 `icon.png` 程序化叠加状态圆点，避免额外资源文件）。
  - Tooltip 显示 `NetRouteGuard v4.0 · 规则模式 · 系统代理:开 · TUN:关`。
- **交互行为（参考 Clash Verge）**：
  - **关闭主窗口（`X`）**：在 `eframe::App::update` 拦截 `ctx.input(|i| i.viewport().close_requested())`；若 `quitting == false`，执行 `CancelClose` + `Visible(false)` 隐藏到托盘，**绝不退出程序或中断内核**。
  - **左键单击/双击托盘图标**：向主线程发送 `ShowWindow` 指令（通过 `ShowWindow(hwnd, SW_SHOW)` + `SW_RESTORE` + `SetForegroundWindow` 唤起隐藏窗口并请求重绘）。
  - **右键托盘菜单**：
    - `打开主界面`
    - 分割线
    - `✓ 系统代理`（点击切换）
    - `✓ TUN 模式`（点击切换，非管理员同样走 UAC 提权流程）
    - `代理模式` 子菜单：`规则 (Rule)` / `全局 (Global)` / `直连 (Direct)`
    - `切换订阅` 子菜单：列出所有订阅并勾选当前项
    - `重启内核`
    - 分割线
    - `完全退出`（置位 `quitting = true`，停止内嵌 Mihomo 内核、按 `auto_off_on_exit` 关闭系统代理与 TUN、移除托盘图标、退出进程）
- **单实例保护升级**（`src/single_instance.rs`）：
  - 移除 `enum_find_nrg` 对 `IsWindowVisible(hwnd) == 0` 的跳过逻辑（或改用发送自定义消息 `WM_APP_NRG_SHOW` 到托盘隐藏窗口），确保应用隐藏在托盘时再次双击桌面图标也能立刻把主窗口唤出来。
  - 增加 `--elevated-handoff` 等待旧实例释放互斥锁逻辑，确保 UAC 提权重启时不会误判为重复启动。

### 4.7 Windows 安装包（`installer/NetRouteGuard.iss`）
- 采用 **Inno Setup 6**（开发/打包阶段通过 `winget install JRSoftware.InnoSetup` 安装）：
  - 安装目录：`{autopf}\NetRouteGuard`（需要写入 Program Files 时自动申请安装权限；支持 64 位架构 `x64compatible`）。
  - 随包内容：`NetRouteGuard.exe`（Release 构建）及图标；默认不捆绑 100 MB 的 `mihomo.exe`/Geo 库，首次启动优先复用本机已有内核或引导一键下载（同时保留若打包目录存在 `core\` 子目录则自动一并安装的可选条件）。
  - 快捷方式：开始菜单必选；桌面快捷方式默认勾选（可取消）；开机自启选项**默认勾选**（勾选后创建 `RunLevel=Highest` 登录计划任务 `NetRouteGuard_AutoStart`，参数 `--start-hidden`，并可在软件设置内随时关闭）。
  - 安装前升级：若检测到旧版本 `NetRouteGuard.exe` 正在运行，使用 Inno Setup `CloseApplications` / 退出参数优雅关闭后再覆盖。
  - 卸载行为：先请求停止运行中的 `NetRouteGuard.exe` 与其托管的 `mihomo.exe`，删除 `NetRouteGuard_AutoStart` 计划任务与快捷方式；弹窗询问是否保留 `%APPDATA%\NetRouteGuard\` 下的订阅、规则与密钥。
  - **自更新适配（工程默认）**：
    - 通过检测 exe 同目录是否存在 Inno Setup 生成的 `unins000.exe` 来判定「安装版」与「便携版」，而非硬编码检查 `Program Files` 路径（兼容自定义安装目录）。
    - `version.json` 新增可选字段 `installerUrl`、`installerSha256`、`installerFileName`，保留现有扁平字段 `downloadUrl` / `sha256` / `fileName` 不破坏 v3.2 便携版自更新；安装版检测到 `installerUrl` 时下载并校验 SHA-256 后通过 UAC 启动安装器覆盖升级。

### 4.8 界面导航与侧边栏调整
保持现有 macOS 风格视觉规范（浅色/深色主题、双 Dock 中轴对齐）：
- **侧边栏导航（8 项，清晰有序）**：
  1. `流量对比`（保留双 Dock）
  2. `节点代理`（**新增**：模式切换、代理组展开、节点选择、一键测速）
  3. `订阅管理`（**新增**：导入 URL / 本地 YAML、流量进度条、到期时间、更新/切换/删除、一键从 Clash Verge 迁移）
  4. `分流规则`（保留双 Dock）
  5. `策略映射`（保留订阅代理组映射表，改为直接映射 NetRouteGuard 自身订阅列表）
  6. `账号同步`（保留 `loncoo.com` E2EE 同步）
  7. `大模型设置`（保留小米 MiMo）
  8. `关于与更新`（含数据目录打开按钮、日志查看入口、开机自启开关、内核状态/下载管理）
- **侧边栏底部固定卡片**：
  - 内嵌内核状态点 + 版本 + 端口（如 `Mihomo v1.19.35 · :7892`）
  - 代理模式分段控制：`规则 | 全局 | 直连`
  - **一键联动** 开关（同时开/关 TUN 与系统代理）
  - 独立 **TUN 模式** 开关（非管理员时带盾牌/提权提示）
  - 独立 **系统代理** 开关
  - `退出时关闭代理`（仅在「完全退出」时生效，关闭窗口隐藏到托盘**不**触发！）
  - 同步卡片：`loncoo.com 同步`

## 5. 测试与验证策略
- **单元测试（纯函数 & 临时目录隔离）**：
  - `core_engine`：运行态 YAML 合成（端口/管道/TUN/防回环护栏/规则注入/`dns` 保留）、端口冲突探测与回退、日志轮转。
  - `subscriptions`：`subscription-userinfo` 解析、`profile-title`（含 `base64:`）解析、Clash Verge `profiles.yaml` 迁移解析（含 `selected` 与去重）、非法 YAML 拒覆保护。
  - `mihomo`：代理组/延迟响应 JSON 解析、URL 编码（含 emoji/中文代理组名）、chunked 解码、rules 构建。
  - `core`：`NETROUTEGUARD_DATA_DIR` 隔离下的一次性旧数据迁移。
  - `single_instance`：互斥锁获取、重复阻止与释放。
- **构建与打包验证**：
  - `cargo test` 全通过，新增模块无严重编译警告。
  - `cargo build --release` 成功。
  - 若 `ISCC.exe` 就绪，编译生成 `dist/NetRouteGuard_Setup_v4.0.0.exe` 并验证安装脚本语法与产物完整性。
- **实机验证清单（完成时提示/协同用户验收）**：
  1. 首次启动迁移旧配置 + 一键导入 Clash Verge 3 个订阅与节点。
  2. 系统代理开启/关闭、节点切换与测速、代理模式切换。
  3. 点击窗口 `X` 确认仅隐藏到托盘不断网；左键托盘唤起；托盘右键切换系统代理/模式/订阅；托盘「完全退出」确认 `mihomo.exe` 退出且系统代理关闭。
  4. 非管理员下点击开启 TUN 触发 UAC 提权重启并成功启用 `Meta`/`NRG` TUN 网卡。
  5. 安装包安装到 `Program Files`、开机自启静默进托盘、升级覆盖保留数据与卸载清理。

## 6. 留给实施阶段的合理自由度
- `tray.rs` 菜单字体与状态图标圆点的像素细节、`core_engine` 下载进度文案与超时具体数值、`节点代理` 页面的卡片列宽与折叠记忆、`NetRouteGuard.iss` 的中文向导页面细节。
- `Cargo.toml` 所需的 `windows-sys` feature 增量（如 `Win32_UI_Shell` 托盘、`Win32_System_JobObjects`、`Win32_Graphics_Gdi` 等），以及版本升至 `4.0.0`。
- 若实现时 `curl` 在某些订阅的中文/emoji 标题或特殊重定向上有边角问题，允许在 `subscriptions.rs` 内补充 header 解码与重试容错。
- 实施拆解时建议按 **模块独立可编译可测试** 的里程碑推进（数据目录迁移 → 内嵌内核引擎 → 订阅与迁移 → 代理组/节点 API → 托盘与防关闭/UAC 提权 → UI 页面整合 → Inno Setup 安装包），尽量减少单次大改动风险。
