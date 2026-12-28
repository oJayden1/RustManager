use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::Arc;
use sysinfo::{ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};

use crate::platform::icons::{extract_small_icon, RawIcon};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSortColumn {
    Name,
    Pid,
    Status,
    Cpu,
    Memory,
    Disk,
    Gpu,
}

impl ProcessSortColumn {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => ProcessSortColumn::Pid,
            2 => ProcessSortColumn::Status,
            3 => ProcessSortColumn::Cpu,
            4 => ProcessSortColumn::Memory,
            5 => ProcessSortColumn::Disk,
            6 => ProcessSortColumn::Gpu,
            _ => ProcessSortColumn::Name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessPriority {
    Low,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
}

impl ProcessPriority {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            0 => ProcessPriority::Low,
            1 => ProcessPriority::BelowNormal,
            3 => ProcessPriority::AboveNormal,
            4 => ProcessPriority::High,
            _ => ProcessPriority::Normal,
        }
    }

    pub fn as_index(self) -> i32 {
        match self {
            ProcessPriority::Low => 0,
            ProcessPriority::BelowNormal => 1,
            ProcessPriority::Normal => 2,
            ProcessPriority::AboveNormal => 3,
            ProcessPriority::High => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ProcessPriority::Low => "Low",
            ProcessPriority::BelowNormal => "Below normal",
            ProcessPriority::Normal => "Normal",
            ProcessPriority::AboveNormal => "Above normal",
            ProcessPriority::High => "High",
        }
    }
}

/// Returns true for core Windows processes whose termination can crash the OS or session.
pub fn is_critical_process(pid: u32, name: &str) -> bool {
    if pid <= 4 {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "lsm.exe"
            | "dwm.exe"
            | "svchost.exe"
            | "fontdrvhost.exe"
    )
}

/// Returns true for Windows shell processes that must never be ended directly and can only be restarted.
pub fn is_restart_only_process(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case("explorer.exe")
}

/// How a process should be restarted safely on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartStrategy {
    /// Windows Explorer (`explorer.exe`): terminate and let Winlogon auto-respawn (or relaunch explicitly).
    ShellExplorer,
    /// Core executable backed by a single Windows service (restarted cleanly via SCM).
    ServiceBacked(&'static str),
    /// Core OS/shell host automatically respawned by Windows when terminated (do not spawn directly).
    OsManaged,
    /// Standard executable (or System32 core exe) restarted via terminate + respawn.
    DirectPath,
    /// Protected kernel/session process or multi-service host that must not be restarted directly.
    Blocked,
}

const EXPLORER_END_BLOCKED_MSG: &str =
    "Windows Explorer cannot be ended. Use Restart Windows Explorer instead.";

/// Classifies the safe restart strategy for a given process PID and image name.
pub fn classify_restart_strategy(pid: u32, name: &str) -> RestartStrategy {
    if pid > 0 && pid <= 4 {
        return RestartStrategy::Blocked;
    }
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "" | "system" | "system idle process" | "smss.exe" | "csrss.exe" | "wininit.exe"
        | "winlogon.exe" | "services.exe" | "lsass.exe" | "lsm.exe" | "svchost.exe" => {
            RestartStrategy::Blocked
        }
        "explorer.exe" => RestartStrategy::ShellExplorer,
        "spoolsv.exe" => RestartStrategy::ServiceBacked("Spooler"),
        "searchindexer.exe" => RestartStrategy::ServiceBacked("WSearch"),
        "audiodg.exe" => RestartStrategy::ServiceBacked("Audiosrv"),
        "dwm.exe"
        | "fontdrvhost.exe"
        | "sihost.exe"
        | "startmenuexperiencehost.exe"
        | "searchhost.exe"
        | "searchui.exe"
        | "searchapp.exe"
        | "shellexperiencehost.exe"
        | "textinputhost.exe"
        | "lockapp.exe"
        | "widgets.exe"
        | "widgetservice.exe"
        | "runtimebroker.exe"
        | "taskhostw.exe" => RestartStrategy::OsManaged,
        _ => RestartStrategy::DirectPath,
    }
}

/// Resolves the canonical path for known Windows core executables when `exe_path` is unavailable.
pub fn resolve_core_exe_path(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let candidate = match lower.as_str() {
        "explorer.exe" => format!(r"{root}\explorer.exe"),
        "ctfmon.exe" | "conhost.exe" | "dllhost.exe" | "rundll32.exe" | "cmd.exe"
        | "powershell.exe" | "taskmgr.exe" | "notepad.exe" | "mmc.exe" | "control.exe" => {
            format!(r"{root}\System32\{lower}")
        }
        "regedit.exe" => format!(r"{root}\regedit.exe"),
        _ => return None,
    };
    Some(candidate)
}

/// Returns true when the UI should enable the Restart action for this process.
pub fn is_restart_supported(pid: u32, name: &str, exe_path: &str) -> bool {
    match classify_restart_strategy(pid, name) {
        RestartStrategy::Blocked => false,
        RestartStrategy::ShellExplorer
        | RestartStrategy::ServiceBacked(_)
        | RestartStrategy::OsManaged => true,
        RestartStrategy::DirectPath => {
            !exe_path.trim().is_empty() || resolve_core_exe_path(name).is_some()
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub status: String,
    pub efficiency_mode: bool,
    pub is_suspended: bool,
    pub cpu_pct: f32,
    pub memory_bytes: u64,
    pub disk_bps: u64,
    pub gpu_pct: f32,
    pub exe_path: String,
    pub icon_key: String,
    pub icon: Option<Arc<RawIcon>>,
    pub group_count: usize,
    pub is_group_child: bool,
    pub is_expanded: bool,
}

pub struct ProcessCollector {
    logical_cpus: f32,
    /// Cache executable paths keyed by (pid, start_time) to avoid repeated disk lookups.
    path_cache: HashMap<(u32, u64), String>,
    /// Cache extracted small RGBA icons keyed by lowercase executable path.
    icon_cache: HashMap<String, Option<Arc<RawIcon>>>,
    /// Reusable buffer for `NtQuerySystemInformation(SystemProcessInformation)`.
    nt_buf: Vec<u8>,
}

impl ProcessCollector {
    pub fn new(sys: &mut System) -> Self {
        sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
        let logical_cpus = sys.cpus().len().max(1) as f32;
        Self {
            logical_cpus,
            path_cache: HashMap::with_capacity(256),
            icon_cache: HashMap::with_capacity(128),
            nt_buf: Vec::new(),
        }
    }

    pub fn trim_caches(&mut self) {
        self.path_cache.clear();
        self.path_cache.shrink_to_fit();
        self.icon_cache.clear();
        self.icon_cache.shrink_to_fit();
        self.nt_buf.clear();
        self.nt_buf.shrink_to_fit();
    }

    fn cached_icon(&mut self, key: &str, exe_path: &str) -> Option<Arc<RawIcon>> {
        if key.is_empty() {
            return None;
        }
        if let Some(cached) = self.icon_cache.get(key) {
            return cached.clone();
        }
        let extracted = extract_small_icon(exe_path).map(Arc::new);
        self.icon_cache.insert(key.to_string(), extracted.clone());
        extracted
    }

    pub fn refresh(&mut self, sys: &mut System, gpu_by_pid: &HashMap<u32, f32>) -> Vec<ProcessEntry> {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage(),
        );

        let suspended_pids = query_suspended_pids(&mut self.nt_buf);
        let mut rows = Vec::with_capacity(sys.processes().len());
        let mut live_keys = HashSet::with_capacity(sys.processes().len());
        let mut live_icon_keys = HashSet::with_capacity(128);

        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 == 0 {
                continue;
            }
            let start_time = proc_.start_time();
            let key = (pid_u32, start_time);

            let (exe_path, efficiency_mode) = if let Some(cached) = self.path_cache.get(&key) {
                let eff = if pid_u32 > 4 {
                    query_efficiency_mode(pid_u32)
                } else {
                    false
                };
                (cached.clone(), eff)
            } else {
                let (resolved, eff) = query_path_and_efficiency(pid_u32);
                self.path_cache.insert(key, resolved.clone());
                (resolved, eff)
            };
            live_keys.insert(key);

            let icon_key = exe_path.to_ascii_lowercase();
            let icon = if icon_key.is_empty() {
                None
            } else {
                live_icon_keys.insert(icon_key.clone());
                self.cached_icon(&icon_key, &exe_path)
            };
            let is_suspended =
                suspended_pids.contains(&pid_u32) || matches!(proc_.status(), ProcessStatus::Stop);

            let disk = proc_.disk_usage();
            let disk_bps = disk.read_bytes.saturating_add(disk.written_bytes);
            let status = if is_suspended {
                "Suspended"
            } else if efficiency_mode {
                "Efficiency"
            } else {
                match proc_.status() {
                    ProcessStatus::Idle => "Idle",
                    ProcessStatus::Zombie => "Terminating",
                    _ => "Running",
                }
            };

            rows.push(ProcessEntry {
                pid: pid_u32,
                name: proc_.name().to_string_lossy().into_owned(),
                status: status.into(),
                efficiency_mode,
                is_suspended,
                cpu_pct: (proc_.cpu_usage() / self.logical_cpus).clamp(0.0, 100.0),
                memory_bytes: proc_.memory(),
                disk_bps,
                gpu_pct: gpu_by_pid.get(&pid_u32).copied().unwrap_or(0.0),
                exe_path,
                icon_key,
                icon,
                group_count: 1,
                is_group_child: false,
                is_expanded: false,
            });
        }

        self.path_cache.retain(|k, _| live_keys.contains(k));
        self.icon_cache.retain(|k, _| live_icon_keys.contains(k));
        rows
    }
}

pub fn group_by_app(rows: &[ProcessEntry]) -> Vec<ProcessEntry> {
    let mut map: HashMap<String, (ProcessEntry, u64)> = HashMap::with_capacity(rows.len());
    for r in rows {
        let key = r.name.to_ascii_lowercase();
        if let Some((agg, best_mem)) = map.get_mut(&key) {
            agg.cpu_pct = (agg.cpu_pct + r.cpu_pct).min(100.0);
            agg.memory_bytes = agg.memory_bytes.saturating_add(r.memory_bytes);
            agg.disk_bps = agg.disk_bps.saturating_add(r.disk_bps);
            agg.gpu_pct = (agg.gpu_pct + r.gpu_pct).min(100.0);
            agg.group_count += 1;
            agg.efficiency_mode &= r.efficiency_mode;
            agg.is_suspended &= r.is_suspended;
            agg.status = if agg.is_suspended {
                "Suspended".into()
            } else if agg.efficiency_mode {
                "Efficiency".into()
            } else {
                "Running".into()
            };
            if agg.exe_path.is_empty() && !r.exe_path.is_empty() {
                agg.exe_path = r.exe_path.clone();
                agg.icon_key = r.icon_key.clone();
            }
            if agg.icon.is_none() && r.icon.is_some() {
                agg.icon = r.icon.clone();
            }
            // Deterministic representative PID: highest single-process memory, tie-break by lowest PID.
            if r.memory_bytes > *best_mem || (r.memory_bytes == *best_mem && r.pid < agg.pid) {
                *best_mem = r.memory_bytes;
                agg.pid = r.pid;
            }
        } else {
            map.insert(key, (r.clone(), r.memory_bytes));
        }
    }
    map.into_values().map(|(entry, _)| entry).collect()
}

fn process_status_rank(p: &ProcessEntry) -> u8 {
    if p.is_suspended {
        0
    } else if p.efficiency_mode {
        1
    } else if p.status.eq_ignore_ascii_case("running") {
        2
    } else {
        3
    }
}

#[cfg(test)]
pub fn filter_and_sort(
    rows: &[ProcessEntry],
    query: &str,
    sort_col: Option<ProcessSortColumn>,
    sort_desc: bool,
    group_apps: bool,
    max_rows: usize,
) -> Vec<ProcessEntry> {
    filter_and_sort_with_expanded(
        rows,
        query,
        sort_col,
        sort_desc,
        group_apps,
        &HashSet::new(),
        max_rows,
    )
}

pub fn filter_and_sort_with_expanded(
    rows: &[ProcessEntry],
    query: &str,
    sort_col: Option<ProcessSortColumn>,
    sort_desc: bool,
    group_apps: bool,
    expanded_groups: &HashSet<String>,
    max_rows: usize,
) -> Vec<ProcessEntry> {
    let q = query.trim().to_ascii_lowercase();
    let matches_query = |r: &ProcessEntry| -> bool {
        if q.is_empty() {
            true
        } else {
            r.name.to_ascii_lowercase().contains(&q)
                || r.pid.to_string().contains(&q)
                || r.status.to_ascii_lowercase().contains(&q)
                || r.exe_path.to_ascii_lowercase().contains(&q)
        }
    };

    let sort_list = |list: &mut Vec<ProcessEntry>| {
        list.sort_by(|a, b| {
            let Some(col) = sort_col else {
                return a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid));
            };
            let ord = match col {
                ProcessSortColumn::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid)),
                ProcessSortColumn::Pid => a.pid.cmp(&b.pid),
                ProcessSortColumn::Status => process_status_rank(a)
                    .cmp(&process_status_rank(b))
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())),
                ProcessSortColumn::Cpu => a
                    .cpu_pct
                    .partial_cmp(&b.cpu_pct)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.memory_bytes.cmp(&b.memory_bytes)),
                ProcessSortColumn::Memory => a
                    .memory_bytes
                    .cmp(&b.memory_bytes)
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())),
                ProcessSortColumn::Disk => a
                    .disk_bps
                    .cmp(&b.disk_bps)
                    .then_with(|| a.memory_bytes.cmp(&b.memory_bytes)),
                ProcessSortColumn::Gpu => a
                    .gpu_pct
                    .partial_cmp(&b.gpu_pct)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.memory_bytes.cmp(&b.memory_bytes)),
            };
            if sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });
    };

    if !group_apps {
        let mut out: Vec<ProcessEntry> = rows
            .iter()
            .filter(|r| matches_query(r))
            .cloned()
            .collect();
        sort_list(&mut out);
        if out.len() > max_rows {
            out.truncate(max_rows);
        }
        return out;
    }

    let mut grouped: Vec<ProcessEntry> = group_by_app(rows)
        .into_iter()
        .filter(|r| matches_query(r))
        .collect();
    sort_list(&mut grouped);

    let mut out = Vec::with_capacity(grouped.len().min(max_rows));
    for mut parent in grouped {
        if out.len() >= max_rows {
            break;
        }
        let key = parent.name.to_ascii_lowercase();
        let expand = parent.group_count > 1 && expanded_groups.contains(&key);
        parent.is_expanded = expand;
        parent.is_group_child = false;
        out.push(parent);

        if expand {
            let mut children: Vec<ProcessEntry> = rows
                .iter()
                .filter(|r| r.name.to_ascii_lowercase() == key)
                .cloned()
                .map(|mut c| {
                    c.is_group_child = true;
                    c.is_expanded = false;
                    c.group_count = 1;
                    c
                })
                .collect();
            sort_list(&mut children);
            for child in children {
                if out.len() >= max_rows {
                    break;
                }
                out.push(child);
            }
        }
    }
    out
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bytes_per_sec: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let b = bytes_per_sec as f64;
    if b >= MB {
        format!("{:.1} MB/s", b / MB)
    } else if b >= KB {
        format!("{:.0} KB/s", b / KB)
    } else {
        "0 KB/s".to_string()
    }
}

#[cfg(windows)]
fn query_path_and_efficiency(pid: u32) -> (String, bool) {
    use std::ffi::c_void;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetProcessInformation, OpenProcess, ProcessPowerThrottling, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return (String::new(), false);
        };
        let mut buf = [0u16; 520];
        let mut len = buf.len() as u32;
        let path_ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let path = if path_ok && len > 0 {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        };

        let eff = if pid > 4 {
            let mut state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: 0,
                StateMask: 0,
            };
            let ok = GetProcessInformation(
                handle,
                ProcessPowerThrottling,
                &mut state as *mut PROCESS_POWER_THROTTLING_STATE as *mut c_void,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
            .is_ok();
            ok && (state.ControlMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
                && (state.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
        } else {
            false
        };

        let _ = CloseHandle(handle);
        (path, eff)
    }
}

#[cfg(not(windows))]
fn query_path_and_efficiency(_pid: u32) -> (String, bool) {
    (String::new(), false)
}

/// Detects Windows 11 Efficiency Mode (EcoQoS) via `GetProcessInformation(ProcessPowerThrottling)`.
#[cfg(windows)]
fn query_efficiency_mode(pid: u32) -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetProcessInformation, OpenProcess, ProcessPowerThrottling,
        PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: 0,
            StateMask: 0,
        };
        let ok = GetProcessInformation(
            handle,
            ProcessPowerThrottling,
            &mut state as *mut PROCESS_POWER_THROTTLING_STATE as *mut c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
        .is_ok();
        let _ = CloseHandle(handle);
        ok && (state.ControlMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
            && (state.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
    }
}

#[cfg(not(windows))]
fn query_efficiency_mode(_pid: u32) -> bool {
    false
}

/// Queries `NtQuerySystemInformation(SystemProcessInformation)` once per refresh (< 1 ms)
/// to find every PID whose threads are all in `StateWait (5)` + `WaitReason::Suspended (5)`,
/// matching Windows 11 Task Manager's Suspended/Sleeping UWP process detection.
#[cfg(all(windows, target_arch = "x86_64"))]
fn query_suspended_pids(buf: &mut Vec<u8>) -> HashSet<u32> {
    use std::ffi::c_void;
    use windows::core::{s, w};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    const SYSTEM_PROCESS_INFORMATION: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
    const PROC_HEADER_SIZE: usize = 0x100;
    const THREAD_ENTRY_SIZE: usize = 0x50;
    const THREAD_STATE_WAITING: u32 = 5;
    const WAIT_REASON_SUSPENDED: u32 = 5;

    let mut suspended = HashSet::new();
    unsafe {
        let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) else {
            return suspended;
        };
        let Some(addr) = GetProcAddress(ntdll, s!("NtQuerySystemInformation")) else {
            return suspended;
        };
        let nt_query: extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32 =
            std::mem::transmute(addr);

        let mut buf_size: u32 = (buf.len() as u32).max(512 * 1024);
        if buf.len() < buf_size as usize {
            buf.resize(buf_size as usize, 0);
        }
        let mut succeeded = false;
        for _ in 0..4 {
            let mut needed = 0u32;
            let status = nt_query(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut needed,
            );
            if status == 0 {
                succeeded = true;
                break;
            } else if status == STATUS_INFO_LENGTH_MISMATCH {
                buf_size = needed.max(buf_size.saturating_mul(2)).min(32 * 1024 * 1024);
                buf.resize(buf_size as usize, 0);
            } else {
                return suspended;
            }
        }
        if !succeeded {
            return suspended;
        }

        let mut offset = 0usize;
        while offset + PROC_HEADER_SIZE <= buf.len() {
            let next_delta = u32::from_le_bytes(
                buf[offset..offset + 4].try_into().unwrap_or([0; 4]),
            ) as usize;
            let num_threads = u32::from_le_bytes(
                buf[offset + 4..offset + 8].try_into().unwrap_or([0; 4]),
            ) as usize;
            let pid = usize::from_le_bytes(
                buf[offset + 0x50..offset + 0x58]
                    .try_into()
                    .unwrap_or([0; 8]),
            ) as u32;

            let record_end = if next_delta == 0 {
                buf.len()
            } else {
                (offset + next_delta).min(buf.len())
            };

            if pid > 4 && num_threads > 0 {
                let threads_start = offset + PROC_HEADER_SIZE;
                let threads_end = threads_start.saturating_add(num_threads * THREAD_ENTRY_SIZE);
                if threads_end <= record_end {
                    let mut all_suspended = true;
                    for t in 0..num_threads {
                        let base = threads_start + t * THREAD_ENTRY_SIZE;
                        let state = u32::from_le_bytes(
                            buf[base + 0x44..base + 0x48].try_into().unwrap_or([0; 4]),
                        );
                        let reason = u32::from_le_bytes(
                            buf[base + 0x48..base + 0x4C].try_into().unwrap_or([0; 4]),
                        );
                        if state != THREAD_STATE_WAITING || reason != WAIT_REASON_SUSPENDED {
                            all_suspended = false;
                            break;
                        }
                    }
                    if all_suspended {
                        suspended.insert(pid);
                    }
                }
            }

            if next_delta == 0 {
                break;
            }
            offset = offset.saturating_add(next_delta);
        }
    }
    suspended
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn query_suspended_pids(_buf: &mut Vec<u8>) -> HashSet<u32> {
    HashSet::new()
}

/// Toggles Windows 11 Efficiency Mode (EcoQoS + Idle/Normal priority) on a process.
pub fn set_efficiency_mode(pid: u32, enable: bool) -> Result<(), String> {
    if pid <= 4 {
        return Err("Cannot change Efficiency Mode on a critical system process.".into());
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{
            OpenProcess, SetPriorityClass, SetProcessInformation, ProcessPowerThrottling,
            IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
            PROCESS_SET_INFORMATION,
        };

        unsafe {
            let handle = OpenProcess(PROCESS_SET_INFORMATION, false, pid).map_err(|_| {
                if GetLastError() == ERROR_ACCESS_DENIED {
                    "Access denied. Run RustManager elevated to toggle Efficiency Mode on this process.".to_string()
                } else {
                    format!("Could not open process (PID {pid}).")
                }
            })?;

            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: if enable {
                    PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                } else {
                    0
                },
            };

            let throttle_res = SetProcessInformation(
                handle,
                ProcessPowerThrottling,
                &state as *const PROCESS_POWER_THROTTLING_STATE as *const c_void,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            );
            if throttle_res.is_err() {
                let _ = CloseHandle(handle);
                return Err(format!(
                    "Failed to {} Efficiency Mode for PID {pid}.",
                    if enable { "enable" } else { "disable" }
                ));
            }
            // Match Windows 11 Task Manager: EcoQoS pairs with Idle priority when enabled,
            // and restores Normal priority when disabled.
            let _ = SetPriorityClass(
                handle,
                if enable {
                    IDLE_PRIORITY_CLASS
                } else {
                    NORMAL_PRIORITY_CLASS
                },
            );
            let _ = CloseHandle(handle);
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Err("Efficiency Mode is Windows-only.".into())
    }
}

#[cfg(windows)]
fn lookup_process_image_name(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            let mut buf = [0u16; 520];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok();
            let _ = CloseHandle(handle);
            if ok && len > 0 {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                let base = full
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&full)
                    .to_string();
                if !base.is_empty() {
                    return Some(base);
                }
            }
        }

        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                if pe.th32ProcessID == pid {
                    let end = pe
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.szExeFile.len());
                    found = Some(String::from_utf16_lossy(&pe.szExeFile[..end]));
                    break;
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

#[cfg(not(windows))]
fn lookup_process_image_name(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
fn terminate_process_unchecked(pid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    if pid <= 4 {
        return Err("Cannot terminate critical system process.".into());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid).map_err(|_| {
            if GetLastError() == ERROR_ACCESS_DENIED {
                "Access denied. Run RustManager elevated to end this process.".to_string()
            } else {
                format!("Could not open process (PID {pid}).")
            }
        })?;
        let res = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        res.map_err(|_| format!("Failed to terminate process (PID {pid})."))
    }
}

pub fn terminate_process(pid: u32) -> Result<(), String> {
    if pid <= 4 {
        return Err("Cannot terminate critical system process.".into());
    }
    if let Some(name) = lookup_process_image_name(pid) {
        if is_restart_only_process(&name) {
            return Err(EXPLORER_END_BLOCKED_MSG.into());
        }
    }
    #[cfg(windows)]
    {
        terminate_process_unchecked(pid)
    }
    #[cfg(not(windows))]
    {
        Err("Process termination is Windows-only.".into())
    }
}

/// Terminates a process and all its descendant processes (parent-PID snapshot walk).
/// Windows Explorer (`explorer.exe`) is protected and will never be ended.
pub fn terminate_process_tree(root_pid: u32) -> Result<usize, String> {
    if root_pid <= 4 {
        return Err("Cannot terminate critical system process.".into());
    }
    if let Some(name) = lookup_process_image_name(root_pid) {
        if is_restart_only_process(&name) {
            return Err(EXPLORER_END_BLOCKED_MSG.into());
        }
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut names_map: HashMap<u32, String> = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|_| "Failed to snapshot process tree.".to_string())?;
            let mut pe = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
                    let end = pe
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.szExeFile.len());
                    names_map.insert(
                        pe.th32ProcessID,
                        String::from_utf16_lossy(&pe.szExeFile[..end]),
                    );
                    children_map
                        .entry(pe.th32ParentProcessID)
                        .or_default()
                        .push(pe.th32ProcessID);
                    if Process32NextW(snap, &mut pe).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }

        // BFS to collect root + all descendants (visited set guards against PID reuse cycles).
        let mut order = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = vec![root_pid];
        while let Some(pid) = queue.pop() {
            if !visited.insert(pid) || pid <= 4 {
                continue;
            }
            if let Some(name) = names_map.get(&pid) {
                if is_restart_only_process(name) {
                    continue;
                }
            }
            order.push(pid);
            if let Some(kids) = children_map.get(&pid) {
                for &k in kids {
                    queue.push(k);
                }
            }
        }

        // Terminate children before parent.
        order.reverse();
        let mut killed = 0usize;
        for pid in order {
            if terminate_process_unchecked(pid).is_ok() {
                killed += 1;
            }
        }
        if killed == 0 {
            Err(format!(
                "Could not end process tree for PID {root_pid}. Elevation may be required."
            ))
        } else {
            Ok(killed)
        }
    }
    #[cfg(not(windows))]
    {
        Err("Process tree termination is Windows-only.".into())
    }
}

/// Terminates all processes matching `process_name` (case-insensitive) for grouped rows.
/// Windows Explorer (`explorer.exe`) is protected and cannot be ended as a group.
pub fn terminate_process_group(process_name: &str) -> Result<usize, String> {
    let target = process_name.trim().to_ascii_lowercase();
    if target.is_empty() {
        return Err("No process group selected.".into());
    }
    if is_restart_only_process(&target) {
        return Err(EXPLORER_END_BLOCKED_MSG.into());
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        let mut pids = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|_| "Failed to snapshot processes.".to_string())?;
            let mut pe = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
                    let end = pe
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.szExeFile.len());
                    let exe = String::from_utf16_lossy(&pe.szExeFile[..end]);
                    if pe.th32ProcessID > 4 && exe.eq_ignore_ascii_case(&target) {
                        pids.push(pe.th32ProcessID);
                    }
                    if Process32NextW(snap, &mut pe).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }

        if pids.is_empty() {
            return Err(format!("No running processes found for '{process_name}'."));
        }
        let mut killed = 0usize;
        for pid in pids {
            if terminate_process_unchecked(pid).is_ok() {
                killed += 1;
            }
        }
        if killed == 0 {
            Err(format!(
                "Could not end '{process_name}'. Elevation may be required."
            ))
        } else {
            Ok(killed)
        }
    }
    #[cfg(not(windows))]
    {
        Err("Process group termination is Windows-only.".into())
    }
}

#[cfg(windows)]
fn list_pids_by_name(target_name: &str) -> Vec<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut pids = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return pids;
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let exe = String::from_utf16_lossy(&pe.szExeFile[..end]);
                if pe.th32ProcessID > 4 && exe.eq_ignore_ascii_case(target_name) {
                    pids.push(pe.th32ProcessID);
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    pids
}

#[cfg(windows)]
fn current_shell_window_pid() -> Option<u32> {
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    unsafe {
        let hwnd = GetShellWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid > 0 {
            Some(pid)
        } else {
            None
        }
    }
}

/// Restarts Windows Explorer (`explorer.exe`) safely.
/// When `target_pid` is `None`, restarts all running `explorer.exe` instances (for grouped rows).
#[cfg(windows)]
fn restart_explorer(target_pid: Option<u32>, exe_path: &str) -> Result<String, String> {
    use std::time::{Duration, Instant};

    let resolved_path = if !exe_path.trim().is_empty() {
        exe_path.trim().to_string()
    } else {
        resolve_core_exe_path("explorer.exe").unwrap_or_else(|| r"C:\Windows\explorer.exe".into())
    };

    let old_shell_pid = current_shell_window_pid();
    let pids = match target_pid {
        Some(pid) if pid > 4 => vec![pid],
        _ => list_pids_by_name("explorer.exe"),
    };

    let killed_shell = old_shell_pid.map(|sp| pids.contains(&sp)).unwrap_or(true);

    let mut killed = 0usize;
    let mut last_err = None;
    for pid in &pids {
        match terminate_process_unchecked(*pid) {
            Ok(()) => killed += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if !pids.is_empty() && killed == 0 {
        return Err(last_err.unwrap_or_else(|| "Failed to restart Windows Explorer.".into()));
    }

    if killed_shell || pids.is_empty() {
        // Give Winlogon's AutoRestartShell a short window to respawn Explorer cleanly at user IL.
        let wait_start = Instant::now();
        let mut respawned = false;
        while wait_start.elapsed() < Duration::from_millis(1500) {
            std::thread::sleep(Duration::from_millis(100));
            if let Some(new_pid) = current_shell_window_pid() {
                if !pids.contains(&new_pid) {
                    respawned = true;
                    break;
                }
            }
        }
        if !respawned {
            Command::new(&resolved_path)
                .spawn()
                .map_err(|e| format!("Windows Explorer closed, but failed to relaunch: {e}"))?;
        }
        Ok("Restarted Windows Explorer.".into())
    } else {
        std::thread::sleep(Duration::from_millis(250));
        Command::new(&resolved_path)
            .spawn()
            .map_err(|e| format!("Explorer window closed, but failed to relaunch: {e}"))?;
        Ok("Restarted Explorer window.".into())
    }
}

pub fn restart_process(pid: u32, name: &str, exe_path: &str) -> Result<String, String> {
    let resolved_name = if !name.trim().is_empty() {
        name.trim().to_string()
    } else if pid > 4 {
        lookup_process_image_name(pid).unwrap_or_default()
    } else {
        String::new()
    };

    // Allow grouped Explorer restart when pid == 0.
    let strategy = if pid == 0 && is_restart_only_process(&resolved_name) {
        RestartStrategy::ShellExplorer
    } else {
        classify_restart_strategy(pid, &resolved_name)
    };

    match strategy {
        RestartStrategy::Blocked => {
            if resolved_name.eq_ignore_ascii_case("svchost.exe") {
                Err("svchost.exe hosts multiple services. Restart the specific service from the Services tab instead.".into())
            } else {
                Err(format!(
                    "'{}' is a protected system process and cannot be restarted directly.",
                    if resolved_name.is_empty() {
                        format!("PID {pid}")
                    } else {
                        resolved_name
                    }
                ))
            }
        }
        RestartStrategy::ShellExplorer => {
            #[cfg(windows)]
            {
                let target = if pid > 4 { Some(pid) } else { None };
                restart_explorer(target, exe_path)
            }
            #[cfg(not(windows))]
            {
                let _ = exe_path;
                Err("Restarting Windows Explorer is Windows-only.".into())
            }
        }
        RestartStrategy::ServiceBacked(service_name) => {
            crate::telemetry::services::perform_service_action(
                service_name,
                crate::telemetry::services::ServiceAction::Restart,
            )?;
            Ok(format!("Restarted {resolved_name} ({service_name} service)."))
        }
        RestartStrategy::OsManaged => {
            #[cfg(windows)]
            {
                terminate_process_unchecked(pid)?;
                Ok(format!(
                    "Restarted {resolved_name}. Windows will relaunch it automatically."
                ))
            }
            #[cfg(not(windows))]
            {
                Err("Process restart is Windows-only.".into())
            }
        }
        RestartStrategy::DirectPath => {
            let launch_path = if !exe_path.trim().is_empty() {
                exe_path.trim().to_string()
            } else if let Some(core_path) = resolve_core_exe_path(&resolved_name) {
                core_path
            } else {
                return Err("Executable path unavailable; cannot restart process.".into());
            };
            #[cfg(windows)]
            {
                terminate_process_unchecked(pid)?;
                std::thread::sleep(std::time::Duration::from_millis(250));
                Command::new(&launch_path)
                    .spawn()
                    .map(|_| format!("Restarted {resolved_name} (PID {pid})."))
                    .map_err(|e| format!("Process ended, but failed to relaunch: {e}"))
            }
            #[cfg(not(windows))]
            {
                let _ = launch_path;
                Err("Process restart is Windows-only.".into())
            }
        }
    }
}

/// Queries the current priority class of a process on demand (e.g. when opening the context menu).
pub fn get_process_priority(pid: u32) -> Option<ProcessPriority> {
    if pid <= 4 {
        return None;
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            GetPriorityClass, OpenProcess, ABOVE_NORMAL_PRIORITY_CLASS,
            BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
            NORMAL_PRIORITY_CLASS, PROCESS_QUERY_LIMITED_INFORMATION, REALTIME_PRIORITY_CLASS,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let raw = GetPriorityClass(handle);
            let _ = CloseHandle(handle);
            match raw {
                v if v == IDLE_PRIORITY_CLASS.0 => Some(ProcessPriority::Low),
                v if v == BELOW_NORMAL_PRIORITY_CLASS.0 => Some(ProcessPriority::BelowNormal),
                v if v == NORMAL_PRIORITY_CLASS.0 => Some(ProcessPriority::Normal),
                v if v == ABOVE_NORMAL_PRIORITY_CLASS.0 => Some(ProcessPriority::AboveNormal),
                v if v == HIGH_PRIORITY_CLASS.0 || v == REALTIME_PRIORITY_CLASS.0 => {
                    Some(ProcessPriority::High)
                }
                _ => None,
            }
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn set_process_priority(pid: u32, priority: ProcessPriority) -> Result<(), String> {
    if pid <= 4 {
        return Err("Cannot change priority of critical system process.".into());
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{
            OpenProcess, SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS,
            BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
            NORMAL_PRIORITY_CLASS, PROCESS_SET_INFORMATION,
        };
        let class = match priority {
            ProcessPriority::Low => IDLE_PRIORITY_CLASS,
            ProcessPriority::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
            ProcessPriority::Normal => NORMAL_PRIORITY_CLASS,
            ProcessPriority::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
            ProcessPriority::High => HIGH_PRIORITY_CLASS,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_SET_INFORMATION, false, pid).map_err(|_| {
                if GetLastError() == ERROR_ACCESS_DENIED {
                    "Access denied. Run RustManager elevated to change priority.".to_string()
                } else {
                    format!("Could not open process (PID {pid}).")
                }
            })?;
            let res = SetPriorityClass(handle, class);
            let _ = CloseHandle(handle);
            res.map_err(|_| format!("Failed to set priority for PID {pid}."))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = priority;
        Err("Priority control is Windows-only.".into())
    }
}

/// Launches a command via `ShellExecuteW` (with optional `"runas"` elevation).
pub fn run_new_task(command_line: &str, elevated: bool) -> Result<(), String> {
    let trimmed = command_line.trim();
    if trimmed.is_empty() {
        return Err("Enter an executable name or command.".into());
    }
    #[cfg(windows)]
    {
        use windows::core::{w, PCWSTR};
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let (file, args) = split_command_line(trimmed);
        let verb = if elevated { w!("runas") } else { w!("open") };
        let file_w: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
        let args_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

        unsafe {
            let res = ShellExecuteW(
                None,
                verb,
                PCWSTR(file_w.as_ptr()),
                if args.is_empty() {
                    PCWSTR::null()
                } else {
                    PCWSTR(args_w.as_ptr())
                },
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
            if (res.0 as isize) > 32 {
                Ok(())
            } else {
                Err(format!("Could not launch '{file}'."))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = elevated;
        Err("Run new task is Windows-only.".into())
    }
}

pub fn split_command_line(raw: &str) -> (String, String) {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
    }
    match s.split_once(char::is_whitespace) {
        Some((exe, args)) => (exe.to_string(), args.trim().to_string()),
        None => (s.to_string(), String::new()),
    }
}

pub fn open_file_location(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("Executable path unavailable for this process.".into());
    }
    Command::new("explorer.exe")
        .arg(format!("/select,{path}"))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to launch Explorer: {e}"))
}

/// Suspends or resumes all threads of a process via `ntdll!NtSuspendProcess` / `NtResumeProcess`.
pub fn set_process_suspended(pid: u32, suspend: bool) -> Result<(), String> {
    if pid <= 4 {
        return Err("Cannot suspend or resume a critical system process.".into());
    }
    #[cfg(windows)]
    {
        use windows::core::{s, w};
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE};
        use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

        unsafe {
            let ntdll = GetModuleHandleW(w!("ntdll.dll"))
                .map_err(|_| "Failed to access ntdll.dll.".to_string())?;
            let proc_name = if suspend {
                s!("NtSuspendProcess")
            } else {
                s!("NtResumeProcess")
            };
            let addr = GetProcAddress(ntdll, proc_name)
                .ok_or_else(|| "Process suspend/resume API unavailable.".to_string())?;
            let nt_fn: extern "system" fn(HANDLE) -> i32 = std::mem::transmute(addr);

            let handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid).map_err(|_| {
                if GetLastError() == ERROR_ACCESS_DENIED {
                    "Access denied. Run RustManager elevated to suspend/resume this process."
                        .to_string()
                } else {
                    format!("Could not open process (PID {pid}).")
                }
            })?;
            let status = nt_fn(handle);
            let _ = CloseHandle(handle);
            if status >= 0 {
                Ok(())
            } else {
                Err(format!(
                    "Failed to {} PID {pid} (NTSTATUS 0x{:08X}).",
                    if suspend { "suspend" } else { "resume" },
                    status as u32
                ))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = suspend;
        Err("Process suspend/resume is Windows-only.".into())
    }
}

/// Queries the full command line of a process on demand via `NtQueryInformationProcess(ProcessCommandLineInformation)`.
pub fn get_process_command_line(pid: u32) -> Result<String, String> {
    if pid <= 4 {
        return Err("Command line unavailable for system process.".into());
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows::core::{s, w};
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE};
        use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

        const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
        const STATUS_BUFFER_TOO_SMALL: i32 = -1073741789; // 0xC0000023

        #[repr(C)]
        struct UnicodeString {
            length: u16,
            max_length: u16,
            buffer: *const u16,
        }

        unsafe {
            let ntdll = GetModuleHandleW(w!("ntdll.dll"))
                .map_err(|_| "Failed to access ntdll.dll.".to_string())?;
            let addr = GetProcAddress(ntdll, s!("NtQueryInformationProcess"))
                .ok_or_else(|| "NtQueryInformationProcess unavailable.".to_string())?;
            let nt_query: extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32 =
                std::mem::transmute(addr);

            let handle =
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(|_| {
                    if GetLastError() == ERROR_ACCESS_DENIED {
                        "Access denied. Run RustManager elevated to read command line.".to_string()
                    } else {
                        format!("Could not open process (PID {pid}).")
                    }
                })?;

            let mut buf = vec![0u8; 4096];
            let mut needed = 0u32;
            let mut status = nt_query(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut needed,
            );
            if (status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL)
                && needed as usize > buf.len()
                && needed <= 1024 * 1024
            {
                buf.resize(needed as usize, 0);
                status = nt_query(
                    handle,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut needed,
                );
            }
            let _ = CloseHandle(handle);

            if status < 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
                return Err(format!("Command line unavailable for PID {pid}."));
            }
            let us = &*(buf.as_ptr() as *const UnicodeString);
            if us.length == 0 || us.buffer.is_null() {
                return Err(format!("Command line is empty for PID {pid}."));
            }
            let slice = std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize);
            let cmd = String::from_utf16_lossy(slice).trim().to_string();
            if cmd.is_empty() {
                Err(format!("Command line is empty for PID {pid}."))
            } else {
                Ok(cmd)
            }
        }
    }
    #[cfg(not(windows))]
    {
        Err("Command line query is Windows-only.".into())
    }
}

/// Returns `(process_affinity_mask, system_affinity_mask)` for a process.
pub fn get_process_affinity(pid: u32) -> Result<(u64, u64), String> {
    if pid <= 4 {
        return Err("Cannot inspect affinity of critical system process.".into());
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{
            GetProcessAffinityMask, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        unsafe {
            let handle =
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(|_| {
                    if GetLastError() == ERROR_ACCESS_DENIED {
                        "Access denied reading CPU affinity.".to_string()
                    } else {
                        format!("Could not open process (PID {pid}).")
                    }
                })?;
            let mut proc_mask = 0usize;
            let mut sys_mask = 0usize;
            let res = GetProcessAffinityMask(handle, &mut proc_mask, &mut sys_mask);
            let _ = CloseHandle(handle);
            res.map(|()| (proc_mask as u64, sys_mask as u64))
                .map_err(|_| format!("Failed to read CPU affinity for PID {pid}."))
        }
    }
    #[cfg(not(windows))]
    {
        Err("CPU affinity is Windows-only.".into())
    }
}

/// Updates a process's CPU affinity bitmask.
pub fn set_process_affinity(pid: u32, mask: u64) -> Result<(), String> {
    if pid <= 4 {
        return Err("Cannot change affinity of critical system process.".into());
    }
    if mask == 0 {
        return Err("At least one CPU core must remain selected.".into());
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{
            OpenProcess, SetProcessAffinityMask, PROCESS_SET_INFORMATION,
        };

        unsafe {
            let handle = OpenProcess(PROCESS_SET_INFORMATION, false, pid).map_err(|_| {
                if GetLastError() == ERROR_ACCESS_DENIED {
                    "Access denied. Run RustManager elevated to change CPU affinity.".to_string()
                } else {
                    format!("Could not open process (PID {pid}).")
                }
            })?;
            let res = SetProcessAffinityMask(handle, mask as usize);
            let _ = CloseHandle(handle);
            res.map_err(|_| format!("Failed to apply CPU affinity for PID {pid}."))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = mask;
        Err("CPU affinity is Windows-only.".into())
    }
}

pub fn encode_search_url(process_name: &str) -> String {
    let mut encoded = String::with_capacity(process_name.len() + 20);
    for b in process_name.trim().bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                encoded.push(b as char);
            }
            b' ' => encoded.push('+'),
            other => {
                use std::fmt::Write;
                let _ = write!(encoded, "%{other:02X}");
            }
        }
    }
    format!("https://www.google.com/search?q={encoded}+windows+process")
}

/// Opens the default browser to search for a process name online.
pub fn search_process_online(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("No process selected.".into());
    }
    let url = encode_search_url(name);
    #[cfg(windows)]
    {
        use windows::core::{w, PCWSTR};
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let url_w: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let res = ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(url_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
            if (res.0 as isize) > 32 {
                Ok(())
            } else {
                Err("Could not open browser for search.".into())
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err("Search online is Windows-only.".into())
    }
}

/// Waits for the user to click any other window on screen (or press Esc to cancel)
/// and returns that window's owning process ID.
pub fn pick_window_pid(own_pid: u32) -> Result<u32, String> {
    #[cfg(windows)]
    {
        use std::time::{Duration, Instant};
        use windows::Win32::Foundation::POINT;
        use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_ESCAPE, VK_LBUTTON};
        use windows::Win32::UI::WindowsAndMessaging::{
            GetAncestor, GetCursorPos, GetWindowThreadProcessId, WindowFromPoint, GA_ROOT,
        };

        let start = Instant::now();
        // Wait for the click that triggered the picker button to be released.
        while start.elapsed() < Duration::from_secs(3) {
            let down = unsafe { (GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16 & 0x8000) != 0 };
            if !down {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut prev_down = false;
        while start.elapsed() < Duration::from_secs(20) {
            let esc = unsafe { (GetAsyncKeyState(VK_ESCAPE.0 as i32) as u16 & 0x8000) != 0 };
            if esc {
                return Err("Window picker cancelled.".into());
            }
            let down = unsafe { (GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16 & 0x8000) != 0 };
            if down && !prev_down {
                let mut pt = POINT::default();
                if unsafe { GetCursorPos(&mut pt).is_ok() } {
                    let hwnd = unsafe { WindowFromPoint(pt) };
                    if !hwnd.0.is_null() {
                        let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
                        let target = if root.0.is_null() { hwnd } else { root };
                        let mut pid = 0u32;
                        unsafe {
                            GetWindowThreadProcessId(target, Some(&mut pid));
                        }
                        if pid > 0 && pid != own_pid {
                            return Ok(pid);
                        }
                    }
                }
            }
            prev_down = down;
            std::thread::sleep(Duration::from_millis(25));
        }
        Err("Window picker timed out.".into())
    }
    #[cfg(not(windows))]
    {
        let _ = own_pid;
        Err("Window picker is Windows-only.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(pid: u32, name: &str, cpu: f32, mem: u64, gpu: f32) -> ProcessEntry {
        let exe_path = format!(r"C:\Apps\{name}");
        ProcessEntry {
            pid,
            name: name.into(),
            status: "Running".into(),
            efficiency_mode: false,
            is_suspended: false,
            cpu_pct: cpu,
            memory_bytes: mem,
            disk_bps: 0,
            gpu_pct: gpu,
            icon_key: exe_path.to_ascii_lowercase(),
            exe_path,
            icon: None,
            group_count: 1,
            is_group_child: false,
            is_expanded: false,
        }
    }

    #[test]
    fn filters_sorts_and_groups_processes() {
        let mut p1 = sample(10, "chrome.exe", 5.0, 400, 2.0);
        p1.efficiency_mode = true;
        p1.status = "Efficiency".into();
        let mut p2 = sample(11, "chrome.exe", 7.0, 800, 3.0);
        p2.efficiency_mode = true;
        p2.status = "Efficiency".into();
        let mut p4 = sample(42, "explorer.exe", 2.0, 300, 1.0);
        p4.is_suspended = true;
        p4.status = "Suspended".into();

        let list = vec![
            p1,
            p2,
            sample(25, "code.exe", 18.0, 1200, 0.5),
            p4,
        ];

        let grouped = filter_and_sort(&list, "", Some(ProcessSortColumn::Memory), true, true, 10);
        assert_eq!(grouped.len(), 3);
        let chrome = grouped.iter().find(|p| p.name == "chrome.exe").unwrap();
        assert_eq!(chrome.group_count, 2);
        // Representative PID is the highest-memory process in the group (PID 11, 800 bytes).
        assert_eq!(chrome.pid, 11);
        assert_eq!(chrome.memory_bytes, 1200);
        assert!(chrome.efficiency_mode);
        assert_eq!(chrome.status, "Efficiency");
        assert!((chrome.cpu_pct - 12.0).abs() < 0.01);
        assert!((chrome.gpu_pct - 5.0).abs() < 0.01);

        // If only one member of a group is in Efficiency Mode, the whole group reports Running.
        let mut mixed_a = sample(100, "edge.exe", 1.0, 500, 0.0);
        mixed_a.efficiency_mode = true;
        mixed_a.status = "Efficiency".into();
        let mixed_b = sample(101, "edge.exe", 2.0, 900, 0.0);
        let mixed_grouped = group_by_app(&[mixed_a, mixed_b]);
        assert_eq!(mixed_grouped.len(), 1);
        assert_eq!(mixed_grouped[0].pid, 101);
        assert!(!mixed_grouped[0].efficiency_mode);
        assert_eq!(mixed_grouped[0].status, "Running");

        let by_gpu = filter_and_sort(&list, "", Some(ProcessSortColumn::Gpu), true, false, 10);
        assert_eq!(by_gpu[0].pid, 11);

        // Status search and sorting group Suspended & Efficiency cleanly.
        let eff_only = filter_and_sort(&list, "efficiency", None, false, false, 10);
        assert_eq!(eff_only.len(), 2);

        let by_status = filter_and_sort(&list, "", Some(ProcessSortColumn::Status), false, false, 10);
        assert_eq!(by_status[0].status, "Suspended");
        assert_eq!(by_status[1].status, "Efficiency");

        // Normal (unsorted / 3rd click reset) falls back to alphabetical Name A->Z.
        let normal = filter_and_sort(&list, "", None, false, false, 10);
        assert_eq!(normal[0].name, "chrome.exe");
        assert_eq!(normal[2].name, "code.exe");
        assert_eq!(normal[3].name, "explorer.exe");
    }

    #[test]
    fn detects_critical_processes() {
        assert!(is_critical_process(0, "System Idle Process"));
        assert!(is_critical_process(4, "System"));
        assert!(is_critical_process(612, "csrss.exe"));
        assert!(is_critical_process(900, "DWM.EXE"));
        assert!(is_critical_process(1100, "svchost.exe"));
        assert!(!is_critical_process(2400, "notepad.exe"));
        assert!(!is_critical_process(5500, "chrome.exe"));
    }

    #[test]
    fn protects_explorer_as_restart_only_and_classifies_core_restarts() {
        assert!(is_restart_only_process("explorer.exe"));
        assert!(is_restart_only_process("  EXPLORER.EXE "));
        assert!(!is_restart_only_process("notepad.exe"));
        assert!(!is_restart_only_process("explorer++.exe"));

        assert_eq!(
            classify_restart_strategy(4200, "explorer.exe"),
            RestartStrategy::ShellExplorer
        );
        assert_eq!(
            classify_restart_strategy(1200, "dwm.exe"),
            RestartStrategy::OsManaged
        );
        assert_eq!(
            classify_restart_strategy(2300, "StartMenuExperienceHost.exe"),
            RestartStrategy::OsManaged
        );
        assert_eq!(
            classify_restart_strategy(2400, "SearchHost.exe"),
            RestartStrategy::OsManaged
        );
        assert_eq!(
            classify_restart_strategy(2500, "spoolsv.exe"),
            RestartStrategy::ServiceBacked("Spooler")
        );
        assert_eq!(
            classify_restart_strategy(2600, "audiodg.exe"),
            RestartStrategy::ServiceBacked("Audiosrv")
        );
        assert_eq!(
            classify_restart_strategy(2700, "SearchIndexer.exe"),
            RestartStrategy::ServiceBacked("WSearch")
        );
        assert_eq!(
            classify_restart_strategy(4, "System"),
            RestartStrategy::Blocked
        );
        assert_eq!(
            classify_restart_strategy(700, "csrss.exe"),
            RestartStrategy::Blocked
        );
        assert_eq!(
            classify_restart_strategy(950, "svchost.exe"),
            RestartStrategy::Blocked
        );
        assert_eq!(
            classify_restart_strategy(3100, "ctfmon.exe"),
            RestartStrategy::DirectPath
        );

        // Explorer and core executables support restart even when exe_path is empty.
        assert!(is_restart_supported(4200, "explorer.exe", ""));
        assert!(is_restart_supported(1200, "dwm.exe", ""));
        assert!(is_restart_supported(2500, "spoolsv.exe", ""));
        assert!(is_restart_supported(3100, "ctfmon.exe", ""));
        assert!(!is_restart_supported(700, "csrss.exe", r"C:\Windows\System32\csrss.exe"));
        assert!(!is_restart_supported(950, "svchost.exe", r"C:\Windows\System32\svchost.exe"));
        assert!(!is_restart_supported(5000, "unknown_app.exe", ""));
        assert!(is_restart_supported(5000, "unknown_app.exe", r"C:\Apps\unknown_app.exe"));

        // Core executable fallback resolution.
        assert!(resolve_core_exe_path("explorer.exe").unwrap().to_ascii_lowercase().ends_with(r"\explorer.exe"));
        assert!(resolve_core_exe_path("ctfmon.exe").unwrap().to_ascii_lowercase().ends_with(r"\system32\ctfmon.exe"));
        assert!(resolve_core_exe_path("custom_app.exe").is_none());

        // Group termination explicitly refuses Explorer.
        let err = terminate_process_group("explorer.exe").unwrap_err();
        assert!(err.to_ascii_lowercase().contains("cannot be ended"));
    }

    #[test]
    fn expands_selected_process_groups_inline() {
        let list = vec![
            sample(10, "chrome.exe", 5.0, 400, 1.0),
            sample(11, "chrome.exe", 12.0, 900, 2.0),
            sample(25, "code.exe", 2.0, 500, 0.0),
        ];
        let mut expanded = HashSet::new();
        expanded.insert("chrome.exe".to_string());

        let rows = filter_and_sort_with_expanded(
            &list,
            "",
            Some(ProcessSortColumn::Cpu),
            true,
            true,
            &expanded,
            20,
        );
        // chrome parent + 2 children + code parent = 4 rows
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].name, "chrome.exe");
        assert!(rows[0].is_expanded);
        assert!(!rows[0].is_group_child);
        assert_eq!(rows[0].group_count, 2);
        assert!(rows[1].is_group_child);
        assert_eq!(rows[1].pid, 11);
        assert!(rows[2].is_group_child);
        assert_eq!(rows[2].pid, 10);
        assert_eq!(rows[3].name, "code.exe");
        assert!(!rows[3].is_group_child);
    }

    #[test]
    fn encodes_process_search_url_safely() {
        assert_eq!(
            encode_search_url("my app.exe"),
            "https://www.google.com/search?q=my+app.exe+windows+process"
        );
    }

    #[test]
    fn splits_quoted_and_unquoted_commands() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\App\app.exe" --flag 1"#),
            (r"C:\Program Files\App\app.exe".into(), "--flag 1".into())
        );
        assert_eq!(
            split_command_line("notepad.exe notes.txt"),
            ("notepad.exe".into(), "notes.txt".into())
        );
        assert_eq!(split_command_line("cmd"), ("cmd".into(), String::new()));
    }
}
