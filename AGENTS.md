# NetRouteGuard 项目开发规则

## 版本号递增规则（强制）

1. **代码修改必须递增版本号**：
   - 凡涉及本仓库代码修改（功能新增、Bug 修复、逻辑或界面调整），必须同步将版本号 Patch 位 **`+1`**（例如 `4.0.0` → `4.0.1`），除非用户明确指定 Minor/Major 升级或要求保持版本号不变。
   - 同一轮任务内若包含多次连续改动或编译修复，只需相对修改前递增一次（无需每改一个文件重复递增）。
   - 仅修改文档、注释、规则文件等非代码内容时，不递增版本号。

2. **同步更新位置**（以 `Cargo.toml` 为单一事实来源）：
   - [Cargo.toml](Cargo.toml)：更新 `[package].version`（自动驱动 `CARGO_PKG_VERSION`、`core::APP_VERSION`、`build.rs` 写入的 PE 文件版本，以及侧栏/更新页版本徽标）。若发生 Major/Minor 变更，再同步检查 `src/main.rs` 窗口标题与 `src/tray.rs` 默认托盘提示中的 `vX.Y` 文案。
   - [installer/NetRouteGuard.iss](installer/NetRouteGuard.iss)：同步更新 `#define MyAppVersion "<X.Y.Z>"`（驱动安装器 `AppVersion` 与输出文件名 `dist\NetRouteGuard_Setup_v<X.Y.Z>.exe`）。
   - [installer/build_installer.ps1](installer/build_installer.ps1)：动态读取 `NetRouteGuard.iss` 中的 `MyAppVersion`，避免硬编码版本号漂移。

3. **产物与构建注意**：
   - 编译更新后，确保 `Cargo.lock` 与新版本一致，并重新生成对应版本的安装包 `dist\NetRouteGuard_Setup_v<X.Y.Z>.exe`。
   - 不要覆盖仓库根目录留存的历史独立版本文件（如 `NetRouteGuard_v3.2.0.exe`）。
