use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.ico");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR missing"));

    let icon_src = manifest_dir.join("app.ico");
    let icon_dst = out_dir.join("app.ico");
    fs::copy(&icon_src, &icon_dst).expect("Failed to copy app.ico");

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "2.3.0".to_string());
    let parts: Vec<u16> = pkg_ver
        .split('.')
        .take(3)
        .map(|s| s.parse::<u16>().unwrap_or(0))
        .collect();
    let major = *parts.first().unwrap_or(&2);
    let minor = *parts.get(1).unwrap_or(&3);
    let patch = *parts.get(2).unwrap_or(&0);
    let ver_comma = format!("{major},{minor},{patch},0");
    let ver_dot = format!("{major}.{minor}.{patch}.0");

    let rc_content = format!(
        r#"1 ICON "app.ico"

1 VERSIONINFO
FILEVERSION     {ver_comma}
PRODUCTVERSION  {ver_comma}
FILEFLAGSMASK   0x3fL
FILEFLAGS       0x0L
FILEOS          0x40004L
FILETYPE        0x1L
FILESUBTYPE     0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "080404b0"
        BEGIN
            VALUE "CompanyName",      "Loncoo\0"
            VALUE "FileDescription",  "NetRouteGuard - Windows 网络路由与连接管理工具\0"
            VALUE "FileVersion",      "{ver_dot}\0"
            VALUE "InternalName",     "NetRouteGuard\0"
            VALUE "OriginalFilename", "NetRouteGuard_v{pkg_ver}.exe\0"
            VALUE "ProductName",      "NetRouteGuard\0"
            VALUE "ProductVersion",   "{ver_dot}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0804, 1200
    END
END
"#
    );

    let rc_path = out_dir.join("app_version.rc");
    fs::write(&rc_path, rc_content).expect("Failed to write app_version.rc");

    let res_path = out_dir.join("app.res");
    let status = Command::new("windres")
        .current_dir(&out_dir)
        .args(["-c", "65001", "app_version.rc", "-O", "coff", "-o"])
        .arg(&res_path)
        .status()
        .expect("Failed to run windres");
    assert!(status.success(), "windres failed");
    println!("cargo:rustc-link-arg={}", res_path.display());
}
