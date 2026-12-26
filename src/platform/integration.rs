use std::path::{Path, PathBuf};

use crate::app_info::{protected_install_path, scheduled_task_name, APP_ID, APP_NAME};
use crate::config::{Config, StartupPrivilege};

pub const IFEO_TASKMGR_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe";
pub const IFEO_DEBUGGER_VALUE: &str = "Debugger";

pub const MANUAL_REVERT_COMMAND: &str =
    r#"reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe" /v Debugger /f"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfeoStatus {
    Default,
    RustManager(String),
    OtherTool(String),
}

impl IfeoStatus {
    pub fn label(&self) -> &'static str {
        match self {
            IfeoStatus::Default => "Windows Default",
            IfeoStatus::RustManager(_) => "RustManager Active",
            IfeoStatus::OtherTool(_) => "Other Tool",
        }
    }
}

pub fn format_ifeo_debugger_value(exe_path: &Path) -> String {
    format!("\"{}\" --from-ifeo", exe_path.display())
}

pub fn classify_ifeo_debugger(raw: Option<&str>) -> IfeoStatus {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return IfeoStatus::Default;
    };
    let lower = val.to_ascii_lowercase();
    let app_lower = APP_ID.to_ascii_lowercase();
    if lower.contains(&format!("{app_lower}.exe")) || lower.contains("--from-ifeo") {
        IfeoStatus::RustManager(val.to_string())
    } else {
        IfeoStatus::OtherTool(val.to_string())
    }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn relaunch_elevated(args: &[&str]) -> Result<(), String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| format!("Cannot resolve executable path: {e}"))?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut param_parts: Vec<String> = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{a}\"")
            } else {
                (*a).to_string()
            }
        })
        .collect();
    if !args
        .iter()
        .any(|a| a.eq_ignore_ascii_case("--elevated-relaunch"))
    {
        param_parts.push("--elevated-relaunch".to_string());
    }
    let params = param_parts.join(" ");
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let res = ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        // ShellExecuteW returns > 32 on success.
        if (res.0 as isize) > 32 {
            Ok(())
        } else {
            Err("Elevation prompt was cancelled or failed.".into())
        }
    }
}

#[cfg(not(windows))]
pub fn relaunch_elevated(_args: &[&str]) -> Result<(), String> {
    Err("UAC elevation is Windows-only.".into())
}

/// Installs the currently running executable to the admin-protected path
/// `C:\Program Files\<APP_ID>\<exe_name>` and registers the all-users Start Menu
/// shortcut (`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\RustManager.lnk`)
/// so Windows Search finds it immediately.
pub fn install_to_program_files() -> Result<PathBuf, String> {
    if !is_elevated() {
        return Err(format!(
            "Administrator rights required to install to {}.",
            protected_install_path().display()
        ));
    }

    let current =
        std::env::current_exe().map_err(|e| format!("Failed to locate current executable: {e}"))?;
    let target = protected_install_path();

    // If already running from the protected path, ensure Start Menu shortcut exists and return cleanly.
    let already_in_place = current
        .canonicalize()
        .ok()
        .zip(target.canonicalize().ok())
        .map(|(a, b)| a == b)
        .unwrap_or(false);

    if !already_in_place {
        let parent = target
            .parent()
            .ok_or_else(|| "Invalid protected install directory.".to_string())?;
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;

        let tmp_target = target.with_extension("exe.tmp");
        std::fs::copy(&current, &tmp_target)
            .map_err(|e| format!("Failed to copy {APP_NAME} to Program Files: {e}"))?;

        let src_len = std::fs::metadata(&current).map(|m| m.len()).unwrap_or(0);
        let tmp_len = std::fs::metadata(&tmp_target).map(|m| m.len()).unwrap_or(0);
        if src_len == 0 || src_len != tmp_len {
            let _ = std::fs::remove_file(&tmp_target);
            return Err("Copied binary size verification failed; aborted safely.".into());
        }

        // Replace existing protected executable safely.
        if target.exists() {
            let old = target.with_extension("exe.old");
            let _ = std::fs::remove_file(&old);
            if std::fs::rename(&target, &old).is_err() {
                // If locked by another process, surface a clear message instead of corrupting state.
                let _ = std::fs::remove_file(&tmp_target);
                return Err(format!(
                    "Close the running {APP_NAME} instance in Program Files before updating."
                ));
            }
            if let Err(e) = std::fs::rename(&tmp_target, &target) {
                let _ = std::fs::rename(&old, &target);
                let _ = std::fs::remove_file(&tmp_target);
                return Err(format!("Failed to finalize install: {e}"));
            }
            let _ = std::fs::remove_file(&old);
        } else {
            std::fs::rename(&tmp_target, &target)
                .map_err(|e| format!("Failed to finalize install: {e}"))?;
        }
    }

    // Create/refresh all-users Start Menu shortcut so Windows Search indexes RustManager.
    create_start_menu_shortcut(&target)?;

    Ok(target)
}

#[cfg(windows)]
mod win_ifeo {
    use super::*;
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW,
        RegQueryInfoKeyW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
        KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ,
        RRF_RT_REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn read_debugger_value() -> Option<String> {
        let sub_w = to_wide(IFEO_TASKMGR_KEY);
        let val_w = to_wide(IFEO_DEBUGGER_VALUE);
        let mut buf = [0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        let ok = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                PCWSTR(val_w.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr() as *mut c_void),
                Some(&mut size),
            )
            .is_ok()
        };
        if !ok || size < 2 {
            return None;
        }
        let len = (size as usize) / 2;
        let s = String::from_utf16_lossy(&buf[..len])
            .trim_end_matches('\0')
            .to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    pub fn write_debugger_value(val: &str) -> Result<(), String> {
        let sub_w = to_wide(IFEO_TASKMGR_KEY);
        let name_w = to_wide(IFEO_DEBUGGER_VALUE);
        let data_w = to_wide(val);
        let byte_slice = unsafe {
            std::slice::from_raw_parts(data_w.as_ptr() as *const u8, data_w.len() * 2)
        };

        unsafe {
            let mut key = HKEY::default();
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_READ,
                None,
                &mut key,
                None,
            )
            .ok()
            .map_err(|e| format!("Failed to open IFEO taskmgr.exe key: {e}"))?;

            let res = RegSetValueExW(key, PCWSTR(name_w.as_ptr()), None, REG_SZ, Some(byte_slice));
            let _ = RegCloseKey(key);
            res.ok()
                .map_err(|e| format!("Failed to write IFEO Debugger value: {e}"))
        }
    }

    fn delete_debugger_in_view(view_flag: REG_SAM_FLAGS) -> Result<(), String> {
        let sub_w = to_wide(IFEO_TASKMGR_KEY);
        let name_w = to_wide(IFEO_DEBUGGER_VALUE);
        let legacy_marker_w = to_wide("RustWTMTaskManager");
        unsafe {
            let mut key = HKEY::default();
            let open_res = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                None,
                KEY_SET_VALUE | KEY_READ | view_flag,
                &mut key,
            );
            if open_res == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            if open_res.is_err() {
                return Err(format!(
                    "Failed to open IFEO taskmgr.exe registry key ({:?}).",
                    open_res
                ));
            }

            let del_res = RegDeleteValueW(key, PCWSTR(name_w.as_ptr()));
            if del_res.is_err() && del_res != ERROR_FILE_NOT_FOUND {
                let _ = RegCloseKey(key);
                return Err(format!(
                    "Failed to delete IFEO Debugger value ({:?}).",
                    del_res
                ));
            }

            // Clean up any leftover legacy marker value so the empty key can be removed cleanly.
            let _ = RegDeleteValueW(key, PCWSTR(legacy_marker_w.as_ptr()));

            // Only delete the taskmgr.exe subkey if it has zero remaining subkeys and values.
            let mut subkeys = 0u32;
            let mut values = 0u32;
            let info_ok = RegQueryInfoKeyW(
                key,
                None,
                None,
                None,
                Some(&mut subkeys),
                None,
                None,
                Some(&mut values),
                None,
                None,
                None,
                None,
            )
            .is_ok();
            let _ = RegCloseKey(key);

            if info_ok && subkeys == 0 && values == 0 {
                let _ = RegDeleteKeyW(HKEY_LOCAL_MACHINE, PCWSTR(sub_w.as_ptr()));
            }
        }
        Ok(())
    }

    pub fn delete_debugger_value_and_cleanup() -> Result<(), String> {
        delete_debugger_in_view(KEY_WOW64_64KEY)?;
        delete_debugger_in_view(KEY_WOW64_32KEY)?;

        // Read-back verification so we never report success if Debugger still exists.
        if let Some(remaining) = read_debugger_value() {
            return Err(format!(
                "IFEO Debugger value is still present after removal ({remaining})."
            ));
        }
        Ok(())
    }
}

pub fn get_ifeo_status() -> IfeoStatus {
    #[cfg(windows)]
    {
        classify_ifeo_debugger(win_ifeo::read_debugger_value().as_deref())
    }
    #[cfg(not(windows))]
    {
        IfeoStatus::Default
    }
}

#[allow(dead_code)]
pub fn enable_ifeo_override(cfg: &mut Config) -> Result<PathBuf, String> {
    if !is_elevated() {
        return Err("Administrator rights required to replace Windows Task Manager.".into());
    }

    // Install binary to admin-protected Program Files location first.
    let installed_exe = install_to_program_files()?;
    let new_value = format_ifeo_debugger_value(&installed_exe);

    #[cfg(windows)]
    {
        // Back up any pre-existing non-RustManager Debugger entry before overwriting.
        let existing = win_ifeo::read_debugger_value();
        if let IfeoStatus::OtherTool(prev) = classify_ifeo_debugger(existing.as_deref()) {
            cfg.previous_ifeo_debugger = Some(prev);
            cfg.save()
                .map_err(|e| format!("Failed to save IFEO backup to config.toml: {e}"))?;
        }

        win_ifeo::write_debugger_value(&new_value)?;

        // Read-back verification: roll back immediately if anything didn't stick.
        let verified = win_ifeo::read_debugger_value();
        if verified.as_deref() != Some(new_value.as_str()) {
            let _ = match &cfg.previous_ifeo_debugger {
                Some(prev) => win_ifeo::write_debugger_value(prev),
                None => win_ifeo::delete_debugger_value_and_cleanup(),
            };
            return Err("IFEO verification failed; reverted to previous state.".into());
        }
    }

    Ok(installed_exe)
}

pub fn disable_ifeo_override(cfg: &mut Config) -> Result<(), String> {
    if !is_elevated() {
        return Err("Administrator rights required to restore Windows Task Manager.".into());
    }

    #[cfg(windows)]
    {
        if let Some(prev) = cfg.previous_ifeo_debugger.clone() {
            win_ifeo::write_debugger_value(&prev)?;
            cfg.previous_ifeo_debugger = None;
            let _ = cfg.save();
        } else {
            win_ifeo::delete_debugger_value_and_cleanup()?;
        }
    }

    Ok(())
}

// ---- Task Scheduler Logon Task (COM ITaskService) ----

#[cfg(windows)]
mod win_task {
    use super::*;
    use windows::core::BSTR;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::TaskScheduler::{
        IExecAction, ILogonTrigger, ITaskService, TaskScheduler, TASK_ACTION_EXEC,
        TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_HIGHEST,
        TASK_RUNLEVEL_LUA, TASK_TRIGGER_LOGON,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::Interface;

    struct ComInitGuard(bool);
    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    /// Holds the `ITaskService` COM object and `ComInitGuard` in strict field declaration order.
    /// Rust drops struct fields top-to-bottom, guaranteeing `service` (`IUnknown::Release`)
    /// is ALWAYS released BEFORE `_com` calls `CoUninitialize()`.
    struct TaskSession {
        service: ITaskService,
        _com: ComInitGuard,
    }

    fn task_folder_and_name() -> (String, String) {
        let full = scheduled_task_name(); // e.g. "\RustManager\Startup"
        if let Some((folder, name)) = full.rsplit_once('\\') {
            (
                if folder.is_empty() {
                    "\\".to_string()
                } else {
                    folder.to_string()
                },
                name.to_string(),
            )
        } else {
            ("\\".to_string(), full)
        }
    }

    fn connect_service() -> Result<TaskSession, String> {
        unsafe {
            // Use STA (COINIT_APARTMENTTHREADED) so it matches winit's OleInitialize
            // on the main UI thread and avoids RPC_E_CHANGED_MODE panics.
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let com = ComInitGuard(hr.is_ok());
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("Failed to initialize Task Scheduler COM: {e}"))?;
            service
                .Connect(&VARIANT::default(), &VARIANT::default(), &VARIANT::default(), &VARIANT::default())
                .map_err(|e| format!("Failed to connect to Task Scheduler: {e}"))?;
            Ok(TaskSession {
                service,
                _com: com,
            })
        }
    }

    pub fn is_startup_task_enabled() -> bool {
        let Ok(session) = connect_service() else {
            return false;
        };
        let (folder_path, name) = task_folder_and_name();
        unsafe {
            let Ok(folder) = session.service.GetFolder(&BSTR::from(folder_path)) else {
                return false;
            };
            folder.GetTask(&BSTR::from(name)).is_ok()
        }
    }

    pub fn set_startup_task(
        enabled: bool,
        privilege: StartupPrivilege,
        exe_override: Option<&Path>,
    ) -> Result<(), String> {
        if privilege == StartupPrivilege::Elevated && enabled && !is_elevated() {
            return Err(
                "Administrator rights required to create an elevated logon task.".into(),
            );
        }

        let session = connect_service()?;
        let service = &session.service;
        let (folder_path, task_name) = task_folder_and_name();

        unsafe {
            if !enabled {
                if let Ok(folder) = service.GetFolder(&BSTR::from(folder_path.clone())) {
                    let _ = folder.DeleteTask(&BSTR::from(task_name), 0);
                }
                return Ok(());
            }

            let root = service
                .GetFolder(&BSTR::from("\\"))
                .map_err(|e| format!("Failed to open root Task Scheduler folder: {e}"))?;
            let folder = match service.GetFolder(&BSTR::from(folder_path.clone())) {
                Ok(f) => f,
                Err(_) => root
                    .CreateFolder(&BSTR::from(APP_ID), &VARIANT::default())
                    .map_err(|e| format!("Failed to create \\{APP_ID} task folder: {e}"))?,
            };

            let def = service
                .NewTask(0)
                .map_err(|e| format!("Failed to create task definition: {e}"))?;

            // Registration info
            if let Ok(reg) = def.RegistrationInfo() {
                let _ = reg.SetDescription(&BSTR::from(format!(
                    "Starts {APP_NAME} silently in the system tray at user logon."
                )));
            }

            // Principal (default HighestAvailable for zero-UAC full functionality!)
            let principal = def
                .Principal()
                .map_err(|e| format!("Failed to access task principal: {e}"))?;
            principal
                .SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)
                .map_err(|e| format!("Failed to set logon type: {e}"))?;
            principal
                .SetRunLevel(match privilege {
                    StartupPrivilege::Elevated => TASK_RUNLEVEL_HIGHEST,
                    StartupPrivilege::Standard => TASK_RUNLEVEL_LUA,
                })
                .map_err(|e| format!("Failed to set run level: {e}"))?;

            // Settings (don't kill on battery, no 72h execution limit, allow start on demand)
            if let Ok(settings) = def.Settings() {
                let _ = settings.SetDisallowStartIfOnBatteries(false.into());
                let _ = settings.SetStopIfGoingOnBatteries(false.into());
                let _ = settings.SetExecutionTimeLimit(&BSTR::from("PT0S"));
                let _ = settings.SetAllowDemandStart(true.into());
                let _ = settings.SetEnabled(true.into());
            }

            // Logon trigger
            let triggers = def
                .Triggers()
                .map_err(|e| format!("Failed to access task triggers: {e}"))?;
            let trig = triggers
                .Create(TASK_TRIGGER_LOGON)
                .map_err(|e| format!("Failed to create logon trigger: {e}"))?;
            let logon_trig: ILogonTrigger = trig
                .cast()
                .map_err(|e| format!("Failed to cast logon trigger: {e}"))?;
            if let Ok(user) = std::env::var("USERNAME") {
                if !user.is_empty() {
                    let _ = logon_trig.SetUserId(&BSTR::from(user));
                }
            }

            // Action: launch RustManager silently in tray
            let exe = match exe_override {
                Some(p) => p.to_path_buf(),
                None => {
                    let protected = protected_install_path();
                    if protected.is_file() {
                        protected
                    } else {
                        std::env::current_exe()
                            .map_err(|e| format!("Failed to locate executable: {e}"))?
                    }
                }
            };
            let actions = def
                .Actions()
                .map_err(|e| format!("Failed to access task actions: {e}"))?;
            let action = actions
                .Create(TASK_ACTION_EXEC)
                .map_err(|e| format!("Failed to create exec action: {e}"))?;
            let exec: IExecAction = action
                .cast()
                .map_err(|e| format!("Failed to cast exec action: {e}"))?;
            exec.SetPath(&BSTR::from(exe.to_string_lossy().as_ref()))
                .map_err(|e| format!("Failed to set task executable path: {e}"))?;
            exec.SetArguments(&BSTR::from("--minimized --from-task"))
                .map_err(|e| format!("Failed to set task arguments: {e}"))?;

            folder
                .RegisterTaskDefinition(
                    &BSTR::from(task_name),
                    &def,
                    TASK_CREATE_OR_UPDATE.0,
                    &VARIANT::default(),
                    &VARIANT::default(),
                    TASK_LOGON_INTERACTIVE_TOKEN,
                    &VARIANT::default(),
                )
                .map_err(|e| format!("Failed to register startup task: {e}"))?;
        }
        Ok(())
    }
}

pub fn is_startup_task_enabled() -> bool {
    #[cfg(windows)]
    {
        win_task::is_startup_task_enabled()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn set_startup_task(
    enabled: bool,
    privilege: StartupPrivilege,
    exe_override: Option<&Path>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_task::set_startup_task(enabled, privilege, exe_override)
    }
    #[cfg(not(windows))]
    {
        let _ = (enabled, privilege, exe_override);
        Err("Task Scheduler integration is Windows-only.".into())
    }
}

// ---- Start Menu & Desktop Shortcuts (COM IShellLinkW + IPersistFile) ----

#[cfg(windows)]
mod win_shortcut {
    use super::*;
    use std::ffi::c_void;
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        FOLDERID_CommonPrograms, FOLDERID_Desktop, IShellLinkW, SHGetKnownFolderPath, ShellLink,
        KF_FLAG_DEFAULT,
    };

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    windows::Win32::System::Com::CoUninitialize();
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
        unsafe {
            let pwstr = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
            let s = pwstr.to_string().ok();
            CoTaskMemFree(Some(pwstr.0 as *const c_void));
            s.filter(|p| !p.is_empty()).map(PathBuf::from)
        }
    }

    pub fn common_start_menu_shortcut_path() -> PathBuf {
        known_folder(&FOLDERID_CommonPrograms)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"))
            .join(format!("{APP_NAME}.lnk"))
    }

    pub fn desktop_shortcut_path() -> Option<PathBuf> {
        known_folder(&FOLDERID_Desktop)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .filter(|v| !v.is_empty())
                    .map(|p| PathBuf::from(p).join("Desktop"))
            })
            .map(|dir| dir.join(format!("{APP_NAME}.lnk")))
    }

    pub fn create_shortcut(
        lnk_path: &Path,
        target_exe: &Path,
        description: &str,
    ) -> Result<(), String> {
        if let Some(parent) = lnk_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create shortcut folder {}: {e}", parent.display()))?;
        }

        unsafe {
            let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let _com = ComGuard(hr.is_ok());

            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("Failed to create ShellLink COM object: {e}"))?;

            let target_w = to_wide(&target_exe.to_string_lossy());
            link.SetPath(PCWSTR(target_w.as_ptr()))
                .map_err(|e| format!("Failed to set shortcut target path: {e}"))?;

            if let Some(dir) = target_exe.parent() {
                let dir_w = to_wide(&dir.to_string_lossy());
                let _ = link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()));
            }

            let desc_w = to_wide(description);
            let _ = link.SetDescription(PCWSTR(desc_w.as_ptr()));

            // Point icon explicitly to embedded resource index 0 in target exe.
            link.SetIconLocation(PCWSTR(target_w.as_ptr()), 0)
                .map_err(|e| format!("Failed to set shortcut icon location: {e}"))?;

            let persist: IPersistFile = link
                .cast()
                .map_err(|e| format!("Failed to access IPersistFile: {e}"))?;

            let lnk_w = to_wide(&lnk_path.to_string_lossy());
            persist
                .Save(PCWSTR(lnk_w.as_ptr()), true)
                .map_err(|e| format!("Failed to save shortcut {}: {e}", lnk_path.display()))?;
        }

        Ok(())
    }
}

pub fn common_start_menu_shortcut_path() -> PathBuf {
    #[cfg(windows)]
    {
        win_shortcut::common_start_menu_shortcut_path()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!(
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\{APP_NAME}.lnk"
        ))
    }
}

pub fn create_start_menu_shortcut(target_exe: &Path) -> Result<PathBuf, String> {
    if !is_elevated() {
        return Err("Administrator rights required to create the Start Menu shortcut.".into());
    }
    let lnk = common_start_menu_shortcut_path();
    #[cfg(windows)]
    {
        win_shortcut::create_shortcut(&lnk, target_exe, &format!("{APP_NAME} — System Monitor"))?;
        Ok(lnk)
    }
    #[cfg(not(windows))]
    {
        let _ = target_exe;
        Err("Shortcuts are Windows-only.".into())
    }
}

pub fn create_desktop_shortcut() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let target = {
            let protected = protected_install_path();
            if protected.is_file() {
                protected
            } else {
                std::env::current_exe()
                    .map_err(|e| format!("Failed to locate current executable: {e}"))?
            }
        };
        let lnk = win_shortcut::desktop_shortcut_path()
            .ok_or_else(|| "Could not resolve Desktop folder path.".to_string())?;
        win_shortcut::create_shortcut(&lnk, &target, &format!("{APP_NAME} — System Monitor"))?;
        Ok(lnk)
    }
    #[cfg(not(windows))]
    {
        Err("Shortcuts are Windows-only.".into())
    }
}

/// Explicit cleanup helper for removing the all-users Start Menu shortcut.
/// Never called by `disable_ifeo_override()` so restoring Task Manager leaves shortcuts intact.
pub fn remove_start_menu_shortcut() -> Result<(), String> {
    if !is_elevated() {
        return Err("Administrator rights required to remove the Start Menu shortcut.".into());
    }
    let lnk = common_start_menu_shortcut_path();
    if lnk.exists() {
        std::fs::remove_file(&lnk)
            .map_err(|e| format!("Failed to remove {}: {e}", lnk.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ifeo_debugger_values() {
        assert_eq!(classify_ifeo_debugger(None), IfeoStatus::Default);
        assert_eq!(classify_ifeo_debugger(Some("")), IfeoStatus::Default);
        assert!(matches!(
            classify_ifeo_debugger(Some(
                r#""C:\Program Files\RustManager\RustManager.exe" --from-ifeo"#
            )),
            IfeoStatus::RustManager(_)
        ));
        assert!(matches!(
            classify_ifeo_debugger(Some(r#"C:\Sysinternals\procexp64.exe"#)),
            IfeoStatus::OtherTool(_)
        ));
    }

    #[test]
    fn formats_ifeo_command_with_quotes_and_flag() {
        let s =
            format_ifeo_debugger_value(Path::new(r"C:\Program Files\RustManager\RustManager.exe"));
        assert_eq!(
            s,
            r#""C:\Program Files\RustManager\RustManager.exe" --from-ifeo"#
        );
    }

    #[test]
    fn com_session_drops_interface_before_couninitialize() {
        use std::cell::RefCell;
        use std::rc::Rc;

        struct TraceDrop(&'static str, Rc<RefCell<Vec<&'static str>>>);
        impl Drop for TraceDrop {
            fn drop(&mut self) {
                self.1.borrow_mut().push(self.0);
            }
        }
        struct SessionOrder {
            _service: TraceDrop,
            _com_guard: TraceDrop,
        }

        let log = Rc::new(RefCell::new(Vec::new()));
        {
            let _session = SessionOrder {
                _service: TraceDrop("service_release", Rc::clone(&log)),
                _com_guard: TraceDrop("co_uninitialize", Rc::clone(&log)),
            };
        }
        assert_eq!(*log.borrow(), vec!["service_release", "co_uninitialize"]);
    }

    #[test]
    fn startup_task_query_on_fresh_thread_tears_down_com_safely() {
        // Fresh thread starts with COM refcount 0 so CoUninitialize actually tears down
        // COM on exit — this directly exercises the 0xC0000005 regression path.
        let handle = std::thread::spawn(|| {
            let _ = is_startup_task_enabled();
            let _ = is_startup_task_enabled();
        });
        handle.join().expect("Task Scheduler COM query panicked or faulted");
    }
}
