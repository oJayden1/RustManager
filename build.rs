use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".to_string());

    slint_build::compile_with_config("ui/app.slint", config)
        .expect("Failed to compile Slint UI");

    embed_windows_resources();

    println!("cargo:rerun-if-changed=ui/");
    println!("cargo:rerun-if-changed=Assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
}

fn embed_windows_resources() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let icon_path = manifest_dir.join("Assets").join("icon.ico");
    assert!(
        icon_path.is_file(),
        "Missing Assets/icon.ico at {}",
        icon_path.display()
    );

    let version_str = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
    let mut parts = version_str
        .split('.')
        .map(|s| s.parse::<u16>().unwrap_or(0))
        .collect::<Vec<_>>();
    parts.resize(4, 0);
    let file_ver_num = format!("{},{},{},{}", parts[0], parts[1], parts[2], parts[3]);
    let file_ver_str = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);

    // Use forward slashes inside the quoted .rc string so windres never interprets backslashes as escapes.
    let icon_rc_path = icon_path.to_string_lossy().replace('\\', "/");

    let rc_content = format!(
        r#"1 ICON "{icon_rc_path}"

1 VERSIONINFO
FILEVERSION {file_ver_num}
PRODUCTVERSION {file_ver_num}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "RustManager\0"
            VALUE "FileDescription", "RustManager\0"
            VALUE "FileVersion", "{file_ver_str}\0"
            VALUE "InternalName", "RustManager\0"
            VALUE "OriginalFilename", "RustManager.exe\0"
            VALUE "ProductName", "RustManager\0"
            VALUE "ProductVersion", "{file_ver_str}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );

    let rc_path = out_dir.join("rustmanager.rc");
    let obj_path = out_dir.join("rustmanager_res.o");
    fs::write(&rc_path, rc_content).expect("Failed to write rustmanager.rc");

    let windres_bin = if Command::new("windres").arg("--version").output().is_ok() {
        "windres"
    } else if Command::new("x86_64-w64-mingw32-windres")
        .arg("--version")
        .output()
        .is_ok()
    {
        "x86_64-w64-mingw32-windres"
    } else {
        panic!("GNU windres not found on PATH; required to embed assets/icon.ico and version info");
    };

    let status = Command::new(windres_bin)
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&obj_path)
        .arg("-O")
        .arg("coff")
        .status()
        .expect("Failed to execute windres");
    assert!(status.success(), "windres failed with status {status}");

    println!("cargo:rustc-link-arg-bins={}", obj_path.display());
}
