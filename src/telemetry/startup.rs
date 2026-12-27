use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::platform::icons::{extract_small_icon, RawIcon};
use crate::platform::integration::is_elevated;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupScope {
    UserRegistry,
    MachineRegistry,
    MachineRegistry32,
    UserFolder,
    MachineFolder,
    ScheduledTask,
}

impl StartupScope {
    pub fn label(self) -> &'static str {
        match self {
            StartupScope::UserRegistry => "Registry (HKCU)",
            StartupScope::MachineRegistry => "Registry (HKLM)",
            StartupScope::MachineRegistry32 => "Registry (HKLM32)",
            StartupScope::UserFolder => "Startup Folder",
            StartupScope::MachineFolder => "Common Startup",
            StartupScope::ScheduledTask => "Task Scheduler",
        }
    }

    pub fn requires_elevation(self) -> bool {
        matches!(
            self,
            StartupScope::MachineRegistry
                | StartupScope::MachineRegistry32
                | StartupScope::MachineFolder
                | StartupScope::ScheduledTask
        )
    }
}

#[derive(Debug, Clone)]
pub struct StartupEntry {
    pub name: String,
    pub publisher: String,
    pub command: String,
    pub exe_path: String,
    pub source_label: String,
    pub scope: StartupScope,
    pub enabled: bool,
    pub requires_admin: bool,
    pub icon: Option<Arc<RawIcon>>,
    /// Full Task Scheduler path (e.g. `\MyApp\Updater`) when `scope == StartupScope::ScheduledTask`.
    pub task_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupSortColumn {
    Name,
    Publisher,
    Source,
    Command,
    Enabled,
}

impl StartupSortColumn {
    pub fn from_index(idx: i32) -> Option<Self> {
        match idx {
            0 => Some(StartupSortColumn::Name),
            1 => Some(StartupSortColumn::Publisher),
            2 => Some(StartupSortColumn::Source),
            3 => Some(StartupSortColumn::Command),
            4 => Some(StartupSortColumn::Enabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StartupFilter {
    #[default]
    All,
    Enabled,
    Disabled,
}

impl StartupFilter {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => StartupFilter::Enabled,
            2 => StartupFilter::Disabled,
            _ => StartupFilter::All,
        }
    }
}

/// Filters and sorts startup entries while returning each item's original stable index in `rows`
/// so toggling an entry after sorting/filtering always targets the exact intended item.
pub fn filter_and_sort_startup(
    rows: &[StartupEntry],
    query: &str,
    state_filter: StartupFilter,
    sort_col: Option<StartupSortColumn>,
    sort_desc: bool,
) -> Vec<(usize, StartupEntry)> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<(usize, StartupEntry)> = rows
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            let state_ok = match state_filter {
                StartupFilter::All => true,
                StartupFilter::Enabled => e.enabled,
                StartupFilter::Disabled => !e.enabled,
            };
            if !state_ok {
                return false;
            }
            if q.is_empty() {
                true
            } else {
                e.name.to_ascii_lowercase().contains(&q)
                    || e.publisher.to_ascii_lowercase().contains(&q)
                    || e.source_label.to_ascii_lowercase().contains(&q)
                    || e.command.to_ascii_lowercase().contains(&q)
            }
        })
        .map(|(idx, e)| (idx, e.clone()))
        .collect();

    out.sort_by(|(_, a), (_, b)| {
        let name_cmp = || a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase());
        let Some(col) = sort_col else {
            return name_cmp();
        };
        let ord = match col {
            StartupSortColumn::Name => name_cmp(),
            StartupSortColumn::Publisher => a
                .publisher
                .to_ascii_lowercase()
                .cmp(&b.publisher.to_ascii_lowercase())
                .then_with(name_cmp),
            StartupSortColumn::Source => a
                .source_label
                .to_ascii_lowercase()
                .cmp(&b.source_label.to_ascii_lowercase())
                .then_with(name_cmp),
            StartupSortColumn::Command => a
                .command
                .to_ascii_lowercase()
                .cmp(&b.command.to_ascii_lowercase())
                .then_with(name_cmp),
            StartupSortColumn::Enabled => a.enabled.cmp(&b.enabled).then_with(name_cmp),
        };
        if sort_desc {
            // For Enabled, keep alphabetical tie-break A->Z even when sorting Enabled-first (Desc).
            if col == StartupSortColumn::Enabled {
                b.enabled.cmp(&a.enabled).then_with(name_cmp)
            } else {
                ord.reverse()
            }
        } else {
            ord
        }
    });

    out
}

/// Decodes Windows' `Explorer\StartupApproved` binary flag.
/// Standard Windows 10/11 rule: even first byte (e.g. 0x02, 0x06) = Enabled;
/// odd first byte (e.g. 0x03) = Disabled. Missing value defaults to Enabled.
pub fn decode_startup_approved(bytes: Option<&[u8]>) -> bool {
    match bytes {
        Some(b) if !b.is_empty() => (b[0] & 1) == 0,
        _ => true,
    }
}

/// Encodes a 12-byte non-destructive `StartupApproved` toggle buffer.
pub fn encode_startup_approved(enabled: bool, filetime_100ns: u64) -> [u8; 12] {
    let mut buf = [0u8; 12];
    if enabled {
        buf[0] = 0x02;
    } else {
        buf[0] = 0x03;
        buf[4..12].copy_from_slice(&filetime_100ns.to_le_bytes());
    }
    buf
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, FILETIME};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
        RRF_RT_REG_BINARY,
    };
    use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;

    const HKCU_RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const HKLM_RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const HKLM_RUN32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";

    const APPROVED_RUN: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const APPROVED_RUN32: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
    const APPROVED_FOLDER: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn current_filetime_u64() -> u64 {
        unsafe {
            let ft: FILETIME = GetSystemTimeAsFileTime();
            ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
        }
    }

    fn read_approved_flag(root: HKEY, approved_subkey: &str, name: &str) -> bool {
        let sub_w = to_wide(approved_subkey);
        let name_w = to_wide(name);
        let mut buf = [0u8; 32];
        let mut size = buf.len() as u32;
        let ok = unsafe {
            RegGetValueW(
                root,
                PCWSTR(sub_w.as_ptr()),
                PCWSTR(name_w.as_ptr()),
                RRF_RT_REG_BINARY,
                None,
                Some(buf.as_mut_ptr() as *mut c_void),
                Some(&mut size),
            )
            .is_ok()
        };
        if ok && size > 0 {
            decode_startup_approved(Some(&buf[..size as usize]))
        } else {
            true
        }
    }

    fn write_approved_flag(
        root: HKEY,
        approved_subkey: &str,
        name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let sub_w = to_wide(approved_subkey);
        let name_w = to_wide(name);
        let data = encode_startup_approved(enabled, current_filetime_u64());
        unsafe {
            let mut key = HKEY::default();
            RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), None, KEY_SET_VALUE, &mut key)
                .ok()
                .map_err(|_| format!("Cannot open StartupApproved key ({approved_subkey})."))?;
            let status = RegSetValueExW(
                key,
                PCWSTR(name_w.as_ptr()),
                None,
                REG_BINARY,
                Some(&data),
            );
            let _ = RegCloseKey(key);
            status
                .ok()
                .map_err(|e| format!("Failed to update StartupApproved flag: {e}"))
        }
    }

    fn enum_run_key(
        root: HKEY,
        run_subkey: &str,
        approved_subkey: &str,
        scope: StartupScope,
        icon_cache: &mut HashMap<String, Option<Arc<RawIcon>>>,
        out: &mut Vec<StartupEntry>,
    ) {
        let sub_w = to_wide(run_subkey);
        unsafe {
            let mut key = HKEY::default();
            if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), None, KEY_READ, &mut key).is_err() {
                return;
            }
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut val_type = 0u32;
                let mut data_buf = [0u8; 2048];
                let mut data_len = data_buf.len() as u32;

                let res = RegEnumValueW(
                    key,
                    idx,
                    Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                );
                if res.is_err() {
                    if res == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    break;
                }
                idx += 1;

                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if name.is_empty() {
                    continue;
                }
                let u16_count = (data_len as usize) / 2;
                let mut wide = Vec::with_capacity(u16_count);
                for chunk in data_buf[..u16_count * 2].chunks_exact(2) {
                    wide.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                }
                let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
                let command = String::from_utf16_lossy(&wide[..end]);
                let enabled = read_approved_flag(root, approved_subkey, &name);
                let exe_path = extract_exe_path(&command);
                let publisher = query_publisher(&exe_path);
                let icon = cached_startup_icon(icon_cache, &exe_path);

                out.push(StartupEntry {
                    name,
                    publisher,
                    command,
                    exe_path,
                    source_label: scope.label().into(),
                    scope,
                    enabled,
                    requires_admin: scope.requires_elevation(),
                    icon,
                    task_path: String::new(),
                });
            }
            let _ = RegCloseKey(key);
        }
    }

    fn cached_startup_icon(
        icon_cache: &mut HashMap<String, Option<Arc<RawIcon>>>,
        path: &str,
    ) -> Option<Arc<RawIcon>> {
        if path.is_empty() {
            return None;
        }
        let key = path.to_ascii_lowercase();
        if let Some(found) = icon_cache.get(&key) {
            return found.clone();
        }
        let extracted = extract_small_icon(path).map(Arc::new);
        icon_cache.insert(key, extracted.clone());
        extracted
    }

    fn enum_startup_folder(
        folder: PathBuf,
        root: HKEY,
        scope: StartupScope,
        icon_cache: &mut HashMap<String, Option<Arc<RawIcon>>>,
        out: &mut Vec<StartupEntry>,
    ) {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return;
        };
        for item in entries.flatten() {
            let path = item.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if file_name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let enabled = read_approved_flag(root, APPROVED_FOLDER, file_name);
            let cmd = path.to_string_lossy().into_owned();
            let publisher = query_publisher(&cmd);
            let icon = cached_startup_icon(icon_cache, &cmd);
            out.push(StartupEntry {
                name: file_name.to_string(),
                publisher,
                exe_path: cmd.clone(),
                command: cmd,
                source_label: scope.label().into(),
                scope,
                enabled,
                requires_admin: scope.requires_elevation(),
                icon,
                task_path: String::new(),
            });
        }
    }

    fn query_publisher(path: &str) -> String {
        use std::ffi::c_void;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        };

        if path.is_empty() || !std::path::Path::new(path).exists() {
            return "—".into();
        }
        let path_w = to_wide(path);
        unsafe {
            let mut handle = 0u32;
            let size = GetFileVersionInfoSizeW(PCWSTR(path_w.as_ptr()), Some(&mut handle));
            if size == 0 || size > 128 * 1024 {
                return "—".into();
            }
            let mut buf = vec![0u8; size as usize];
            if GetFileVersionInfoW(
                PCWSTR(path_w.as_ptr()),
                Some(0),
                size,
                buf.as_mut_ptr() as *mut c_void,
            )
            .is_err()
            {
                return "—".into();
            }
            let mut trans_ptr: *mut c_void = std::ptr::null_mut();
            let mut trans_len = 0u32;
            let mut lang_cp = (0x0409u16, 0x04B0u16);
            let trans_q = to_wide(r"\VarFileInfo\Translation");
            if VerQueryValueW(
                buf.as_ptr() as *const c_void,
                PCWSTR(trans_q.as_ptr()),
                &mut trans_ptr,
                &mut trans_len,
            )
            .as_bool()
                && !trans_ptr.is_null()
                && trans_len >= 4
            {
                let pair = std::slice::from_raw_parts(trans_ptr as *const u16, 2);
                lang_cp = (pair[0], pair[1]);
            }

            let sub = format!(
                r"\StringFileInfo\{:04x}{:04x}\CompanyName",
                lang_cp.0, lang_cp.1
            );
            let sub_w = to_wide(&sub);
            let mut val_ptr: *mut c_void = std::ptr::null_mut();
            let mut val_len = 0u32;
            if VerQueryValueW(
                buf.as_ptr() as *const c_void,
                PCWSTR(sub_w.as_ptr()),
                &mut val_ptr,
                &mut val_len,
            )
            .as_bool()
                && !val_ptr.is_null()
                && val_len > 0
            {
                let slice = std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize);
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let name = String::from_utf16_lossy(&slice[..end]).trim().to_string();
                if !name.is_empty() {
                    return name;
                }
            }
            "—".into()
        }
    }

    fn enum_scheduled_logon_tasks(
        icon_cache: &mut HashMap<String, Option<Arc<RawIcon>>>,
        out: &mut Vec<StartupEntry>,
    ) {
        use windows::core::{Interface, BSTR};
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
        use windows::Win32::System::TaskScheduler::{
            IExecAction, ITaskFolder, ITaskService, TaskScheduler, TASK_ACTION_EXEC,
            TASK_TRIGGER_LOGON,
        };
        use windows::Win32::System::Variant::VARIANT;

        fn walk_folder(
            folder: &ITaskFolder,
            depth: usize,
            icon_cache: &mut HashMap<String, Option<Arc<RawIcon>>>,
            out: &mut Vec<StartupEntry>,
        ) {
            if depth > 4 {
                return;
            }
            unsafe {
                if let Ok(tasks) = folder.GetTasks(0) {
                    let count = tasks.Count().unwrap_or(0);
                    for i in 1..=count {
                        let Ok(task) = tasks.get_Item(&VARIANT::from(i)) else {
                            continue;
                        };
                        let Ok(def) = task.Definition() else {
                            continue;
                        };
                        let Ok(triggers) = def.Triggers() else {
                            continue;
                        };
                        let mut t_count = 0i32;
                        let _ = triggers.Count(&mut t_count);
                        let mut has_logon = false;
                        for ti in 1..=t_count {
                            if let Ok(tr) = triggers.get_Item(ti) {
                                let mut t_type =
                                    windows::Win32::System::TaskScheduler::TASK_TRIGGER_TYPE2(0);
                                if tr.Type(&mut t_type).is_ok() && t_type == TASK_TRIGGER_LOGON {
                                    has_logon = true;
                                    break;
                                }
                            }
                        }
                        if !has_logon {
                            continue;
                        }

                        let task_path = task.Path().map(|b| b.to_string()).unwrap_or_default();
                        let name = task.Name().map(|b| b.to_string()).unwrap_or_default();
                        if name.is_empty() || task_path.is_empty() {
                            continue;
                        }

                        let enabled = task.Enabled().map(|v| v.as_bool()).unwrap_or(true);
                        let mut command = String::new();
                        let mut exe_path = String::new();
                        if let Ok(actions) = def.Actions() {
                            let mut a_count = 0i32;
                            let _ = actions.Count(&mut a_count);
                            for ai in 1..=a_count {
                                if let Ok(act) = actions.get_Item(ai) {
                                    let mut a_type =
                                        windows::Win32::System::TaskScheduler::TASK_ACTION_TYPE(0);
                                    if act.Type(&mut a_type).is_ok() && a_type == TASK_ACTION_EXEC {
                                        if let Ok(exec) = act.cast::<IExecAction>() {
                                            let mut p_bstr = BSTR::new();
                                            let _ = exec.Path(&mut p_bstr);
                                            let p = p_bstr.to_string();
                                            let mut args_bstr = BSTR::new();
                                            let _ = exec.Arguments(&mut args_bstr);
                                            let args = args_bstr.to_string();
                                            exe_path = extract_exe_path(&p);
                                            command = if args.trim().is_empty() {
                                                p
                                            } else {
                                                format!("{p} {args}")
                                            };
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        let publisher = query_publisher(&exe_path);
                        let icon = cached_startup_icon(icon_cache, &exe_path);
                        out.push(StartupEntry {
                            name,
                            publisher,
                            command,
                            exe_path,
                            source_label: StartupScope::ScheduledTask.label().into(),
                            scope: StartupScope::ScheduledTask,
                            enabled,
                            requires_admin: true,
                            icon,
                            task_path,
                        });
                    }
                }

                if let Ok(subfolders) = folder.GetFolders(0) {
                    let f_count = subfolders.Count().unwrap_or(0);
                    for i in 1..=f_count {
                        if let Ok(sub) = subfolders.get_Item(&VARIANT::from(i)) {
                            let path = sub.Path().map(|b| b.to_string()).unwrap_or_default();
                            let lower = path.to_ascii_lowercase();
                            // Skip built-in Windows OS maintenance folders so the list stays focused on user/app tasks.
                            if lower.starts_with(r"\microsoft\windows")
                                || lower.starts_with(r"\microsoft\office")
                                || lower == r"\microsoft"
                            {
                                continue;
                            }
                            walk_folder(&sub, depth + 1, icon_cache, out);
                        }
                    }
                }
            }
        }

        unsafe {
            let Ok(service): Result<ITaskService, _> =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            else {
                return;
            };
            if service
                .Connect(
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                )
                .is_err()
            {
                return;
            }
            if let Ok(root) = service.GetFolder(&BSTR::from("\\")) {
                walk_folder(&root, 0, icon_cache, out);
            }
        }
    }

    fn set_scheduled_task_enabled(task_path: &str, enabled: bool) -> Result<(), String> {
        use windows::core::BSTR;
        use windows::Win32::Foundation::VARIANT_BOOL;
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
        use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
        use windows::Win32::System::Variant::VARIANT;

        let (folder_path, task_name) = match task_path.rfind('\\') {
            Some(0) => ("\\", &task_path[1..]),
            Some(idx) => (&task_path[..idx], &task_path[idx + 1..]),
            None => ("\\", task_path),
        };
        unsafe {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("Failed to open Task Scheduler: {e}"))?;
            service
                .Connect(
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                )
                .map_err(|e| format!("Failed to connect to Task Scheduler: {e}"))?;
            let folder = service
                .GetFolder(&BSTR::from(folder_path))
                .map_err(|e| format!("Could not open task folder '{folder_path}': {e}"))?;
            let task = folder
                .GetTask(&BSTR::from(task_name))
                .map_err(|e| format!("Could not find task '{task_name}': {e}"))?;
            task.SetEnabled(VARIANT_BOOL::from(enabled))
                .map_err(|e| format!("Failed to update scheduled task '{task_name}': {e}"))?;
            Ok(())
        }
    }

    pub fn list_startup_entries() -> Vec<StartupEntry> {
        let mut out = Vec::new();
        let mut icon_cache: HashMap<String, Option<Arc<RawIcon>>> = HashMap::with_capacity(32);
        enum_run_key(
            HKEY_CURRENT_USER,
            HKCU_RUN,
            APPROVED_RUN,
            StartupScope::UserRegistry,
            &mut icon_cache,
            &mut out,
        );
        enum_run_key(
            HKEY_LOCAL_MACHINE,
            HKLM_RUN,
            APPROVED_RUN,
            StartupScope::MachineRegistry,
            &mut icon_cache,
            &mut out,
        );
        enum_run_key(
            HKEY_LOCAL_MACHINE,
            HKLM_RUN32,
            APPROVED_RUN32,
            StartupScope::MachineRegistry32,
            &mut icon_cache,
            &mut out,
        );

        if let Some(appdata) = std::env::var_os("APPDATA") {
            let user_dir = PathBuf::from(appdata)
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            enum_startup_folder(
                user_dir,
                HKEY_CURRENT_USER,
                StartupScope::UserFolder,
                &mut icon_cache,
                &mut out,
            );
        }
        if let Some(progdata) = std::env::var_os("ProgramData") {
            let common_dir = PathBuf::from(progdata)
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            enum_startup_folder(
                common_dir,
                HKEY_LOCAL_MACHINE,
                StartupScope::MachineFolder,
                &mut icon_cache,
                &mut out,
            );
        }

        enum_scheduled_logon_tasks(&mut icon_cache, &mut out);

        out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
        out
    }

    pub fn set_startup_enabled(
        scope: StartupScope,
        name: &str,
        task_path: &str,
        enabled: bool,
    ) -> Result<(), String> {
        if scope.requires_elevation() && !is_elevated() {
            return Err(
                "Administrator rights required to change machine-wide startup apps or scheduled tasks."
                    .into(),
            );
        }
        if scope == StartupScope::ScheduledTask {
            let path = if task_path.is_empty() { name } else { task_path };
            return set_scheduled_task_enabled(path, enabled);
        }
        let (root, approved_subkey) = match scope {
            StartupScope::UserRegistry => (HKEY_CURRENT_USER, APPROVED_RUN),
            StartupScope::MachineRegistry => (HKEY_LOCAL_MACHINE, APPROVED_RUN),
            StartupScope::MachineRegistry32 => (HKEY_LOCAL_MACHINE, APPROVED_RUN32),
            StartupScope::UserFolder => (HKEY_CURRENT_USER, APPROVED_FOLDER),
            StartupScope::MachineFolder => (HKEY_LOCAL_MACHINE, APPROVED_FOLDER),
            StartupScope::ScheduledTask => unreachable!(),
        };
        write_approved_flag(root, approved_subkey, name, enabled)
    }
}

/// Expands Windows `%VAR%` environment variables (such as `%LOCALAPPDATA%` in `REG_EXPAND_SZ`
/// startup commands) using a supplied lookup function so it can be unit-tested deterministically.
pub fn expand_env_vars_with<F>(raw: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Some(val) = lookup(var_name) {
                    out.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            out.push('%');
            out.push_str(var_name);
            out.push('%');
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

pub fn expand_env_vars(raw: &str) -> String {
    expand_env_vars_with(raw, |name| std::env::var(name).ok())
}

pub fn extract_exe_path(command: &str) -> String {
    let expanded = expand_env_vars(command);
    let (file, _) = crate::telemetry::processes::split_command_line(&expanded);
    file.trim_matches('"').to_string()
}

pub fn list_startup_entries() -> Vec<StartupEntry> {
    #[cfg(windows)]
    {
        win::list_startup_entries()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn set_startup_enabled(
    scope: StartupScope,
    name: &str,
    task_path: &str,
    enabled: bool,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::set_startup_enabled(scope, name, task_path, enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (scope, name, task_path, enabled);
        Err("Startup management is Windows-only.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_startup_approved_flags() {
        assert!(decode_startup_approved(None));
        assert!(decode_startup_approved(Some(&[0x02, 0, 0, 0])));
        assert!(decode_startup_approved(Some(&[0x06, 0, 0, 0])));
        assert!(!decode_startup_approved(Some(&[0x03, 0, 0, 0])));
        assert!(!decode_startup_approved(Some(&[0x01, 0, 0, 0])));
    }

    #[test]
    fn encodes_reversible_startup_approved_bytes() {
        let on = encode_startup_approved(true, 123456);
        assert!(decode_startup_approved(Some(&on)));
        assert_eq!(on.len(), 12);

        let off = encode_startup_approved(false, 987654321);
        assert!(!decode_startup_approved(Some(&off)));
        let stored_ts = u64::from_le_bytes(off[4..12].try_into().unwrap());
        assert_eq!(stored_ts, 987654321);
    }

    #[test]
    fn filters_sorts_and_preserves_original_startup_indices() {
        let rows = vec![
            StartupEntry {
                name: "Discord".into(),
                publisher: "Discord Inc.".into(),
                command: r"C:\Discord\Update.exe".into(),
                exe_path: r"C:\Discord\Update.exe".into(),
                source_label: "Registry (HKCU)".into(),
                scope: StartupScope::UserRegistry,
                enabled: false,
                requires_admin: false,
                icon: None,
                task_path: String::new(),
            },
            StartupEntry {
                name: "Nearby Share".into(),
                publisher: "Google".into(),
                command: r"C:\Google\nearby.exe".into(),
                exe_path: r"C:\Google\nearby.exe".into(),
                source_label: "Registry (HKLM)".into(),
                scope: StartupScope::MachineRegistry,
                enabled: true,
                requires_admin: true,
                icon: None,
                task_path: String::new(),
            },
            StartupEntry {
                name: "AppAlpha".into(),
                publisher: "Acme".into(),
                command: r"C:\Acme\alpha.exe".into(),
                exe_path: r"C:\Acme\alpha.exe".into(),
                source_label: "Startup Folder".into(),
                scope: StartupScope::UserFolder,
                enabled: true,
                requires_admin: false,
                icon: None,
                task_path: String::new(),
            },
        ];

        // Enabled-first (Desc) puts Enabled items first in A->Z order and keeps original cache indices.
        let enabled_first =
            filter_and_sort_startup(&rows, "", StartupFilter::All, Some(StartupSortColumn::Enabled), true);
        assert_eq!(enabled_first[0].1.name, "AppAlpha");
        assert_eq!(enabled_first[0].0, 2);
        assert_eq!(enabled_first[1].1.name, "Nearby Share");
        assert_eq!(enabled_first[1].0, 1);
        assert_eq!(enabled_first[2].1.name, "Discord");
        assert_eq!(enabled_first[2].0, 0);

        // Disabled filter + search
        let disabled_only =
            filter_and_sort_startup(&rows, "disc", StartupFilter::Disabled, None, false);
        assert_eq!(disabled_only.len(), 1);
        assert_eq!(disabled_only[0].0, 0);

        // Source sort ascending
        let by_source =
            filter_and_sort_startup(&rows, "", StartupFilter::All, Some(StartupSortColumn::Source), false);
        assert_eq!(by_source[0].1.source_label, "Registry (HKCU)");
        assert_eq!(by_source[2].1.source_label, "Startup Folder");
    }

    #[test]
    fn expands_percent_env_vars_in_startup_commands() {
        let expanded = expand_env_vars_with(
            r#""%LOCALAPPDATA%\MyApp\app.exe" --tray %UNKNOWN%"#,
            |k| match k {
                "LOCALAPPDATA" => Some(r"C:\Users\Jay\AppData\Local".into()),
                _ => None,
            },
        );
        assert_eq!(
            expanded,
            r#""C:\Users\Jay\AppData\Local\MyApp\app.exe" --tray %UNKNOWN%"#
        );
    }
}
