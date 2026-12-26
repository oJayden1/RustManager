/// Single source of truth for application identity.
/// Renaming the app only requires updating `APP_NAME` (and optionally `APP_ID`).
pub const APP_NAME: &str = "RustManager";
pub const APP_ID: &str = "RustManager";
pub const LEGACY_APP_ID: &str = "WinPulse";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn mutex_name() -> String {
    format!(r"Local\{APP_ID}-SingleInstance")
}

pub fn pipe_name() -> String {
    format!(r"\\.\pipe\{APP_ID}-ipc")
}

pub fn exe_name() -> String {
    format!("{APP_ID}.exe")
}

pub fn protected_install_path() -> std::path::PathBuf {
    std::path::PathBuf::from(r"C:\Program Files")
        .join(APP_ID)
        .join(exe_name())
}

pub fn scheduled_task_name() -> String {
    format!(r"\{APP_ID}\Startup")
}
