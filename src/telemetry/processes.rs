use std::collections::{HashMap, HashSet};
use std::process::Command;
use sysinfo::{ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};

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

    pub fn label(self) -> &'static str {
        match self {
            ProcessPriority::Low => "Low",
            ProcessPriority::BelowNormal => "Below Normal",
            ProcessPriority::Normal => "Normal",
            ProcessPriority::AboveNormal => "Above Normal",
            ProcessPriority::High => "High",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub status: String,
    pub cpu_pct: f32,
    pub memory_bytes: u64,
    pub disk_bps: u64,
    pub gpu_pct: f32,
    pub exe_path: String,
    pub group_count: usize,
}

pub struct ProcessCollector {
    logical_cpus: f32,
    /// Cache executable paths keyed by (pid, start_time) to avoid repeated disk lookups.
    path_cache: HashMap<(u32, u64), String>,
}

impl ProcessCollector {
    pub fn new(sys: &mut System) -> Self {
        sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
        let logical_cpus = sys.cpus().len().max(1) as f32;
        Self {
            logical_cpus,
            path_cache: HashMap::with_capacity(256),
        }
    }

    pub fn trim_caches(&mut self) {
        self.path_cache.clear();
        self.path_cache.shrink_to_fit();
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

        let mut rows = Vec::with_capacity(sys.processes().len());
        let mut live_keys = HashSet::with_capacity(sys.processes().len());

        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 == 0 {
                continue;
            }
            let start_time = proc_.start_time();
            let key = (pid_u32, start_time);

            let exe_path = if let Some(cached) = self.path_cache.get(&key) {
                cached.clone()
            } else {
                let resolved = query_process_path(pid_u32);
                self.path_cache.insert(key, resolved.clone());
                resolved
            };
            live_keys.insert(key);

            let disk = proc_.disk_usage();
            let disk_bps = disk.read_bytes.saturating_add(disk.written_bytes);
            let status = match proc_.status() {
                ProcessStatus::Stop => "Suspended",
                ProcessStatus::Idle => "Idle",
                ProcessStatus::Sleep => "Running",
                ProcessStatus::Run => "Running",
                ProcessStatus::Zombie => "Terminating",
                _ => "Running",
            };

            rows.push(ProcessEntry {
                pid: pid_u32,
                name: proc_.name().to_string_lossy().into_owned(),
                status: status.into(),
                cpu_pct: (proc_.cpu_usage() / self.logical_cpus).clamp(0.0, 100.0),
                memory_bytes: proc_.memory(),
                disk_bps,
                gpu_pct: gpu_by_pid.get(&pid_u32).copied().unwrap_or(0.0),
                exe_path,
                group_count: 1,
            });
        }

        self.path_cache.retain(|k, _| live_keys.contains(k));
        rows
    }
}

pub fn group_by_app(rows: &[ProcessEntry]) -> Vec<ProcessEntry> {
    let mut map: HashMap<String, ProcessEntry> = HashMap::with_capacity(rows.len());
    for r in rows {
        let key = r.name.to_ascii_lowercase();
        if let Some(agg) = map.get_mut(&key) {
            agg.cpu_pct = (agg.cpu_pct + r.cpu_pct).min(100.0);
            agg.memory_bytes = agg.memory_bytes.saturating_add(r.memory_bytes);
            agg.disk_bps = agg.disk_bps.saturating_add(r.disk_bps);
            agg.gpu_pct = (agg.gpu_pct + r.gpu_pct).min(100.0);
            agg.group_count += 1;
            if agg.exe_path.is_empty() && !r.exe_path.is_empty() {
                agg.exe_path = r.exe_path.clone();
            }
            if r.memory_bytes > 0 && agg.pid == 0 {
                agg.pid = r.pid;
            }
        } else {
            map.insert(key, r.clone());
        }
    }
    map.into_values().collect()
}

pub fn filter_and_sort(
    rows: &[ProcessEntry],
    query: &str,
    sort_col: Option<ProcessSortColumn>,
    sort_desc: bool,
    group_apps: bool,
    max_rows: usize,
) -> Vec<ProcessEntry> {
    let source = if group_apps {
        group_by_app(rows)
    } else {
        rows.to_vec()
    };

    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<ProcessEntry> = source
        .into_iter()
        .filter(|r| {
            if q.is_empty() {
                true
            } else {
                r.name.to_ascii_lowercase().contains(&q)
                    || r.pid.to_string().contains(&q)
                    || r.exe_path.to_ascii_lowercase().contains(&q)
            }
        })
        .collect();

    out.sort_by(|a, b| {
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
            ProcessSortColumn::Status => a
                .status
                .cmp(&b.status)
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

    if out.len() > max_rows {
        out.truncate(max_rows);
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
fn query_process_path(pid: u32) -> String {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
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
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        }
    }
}

#[cfg(not(windows))]
fn query_process_path(_pid: u32) -> String {
    String::new()
}

pub fn terminate_process(pid: u32) -> Result<(), String> {
    if pid <= 4 {
        return Err("Cannot terminate critical system process.".into());
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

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
    #[cfg(not(windows))]
    {
        Err("Process termination is Windows-only.".into())
    }
}

/// Terminates a process and all its descendant processes (parent-PID snapshot walk).
pub fn terminate_process_tree(root_pid: u32) -> Result<usize, String> {
    if root_pid <= 4 {
        return Err("Cannot terminate critical system process.".into());
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|_| "Failed to snapshot process tree.".to_string())?;
            let mut pe = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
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
            if terminate_process(pid).is_ok() {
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

pub fn restart_process(pid: u32, exe_path: &str) -> Result<(), String> {
    if exe_path.trim().is_empty() {
        return Err("Executable path unavailable; cannot restart process.".into());
    }
    terminate_process(pid)?;
    std::thread::sleep(std::time::Duration::from_millis(250));
    Command::new(exe_path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Process ended, but failed to relaunch: {e}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(pid: u32, name: &str, cpu: f32, mem: u64, gpu: f32) -> ProcessEntry {
        ProcessEntry {
            pid,
            name: name.into(),
            status: "Running".into(),
            cpu_pct: cpu,
            memory_bytes: mem,
            disk_bps: 0,
            gpu_pct: gpu,
            exe_path: format!(r"C:\Apps\{name}"),
            group_count: 1,
        }
    }

    #[test]
    fn filters_sorts_and_groups_processes() {
        let list = vec![
            sample(10, "chrome.exe", 5.0, 800, 2.0),
            sample(11, "chrome.exe", 7.0, 400, 3.0),
            sample(25, "code.exe", 18.0, 1200, 0.5),
            sample(42, "explorer.exe", 2.0, 300, 1.0),
        ];

        let grouped = filter_and_sort(&list, "", Some(ProcessSortColumn::Memory), true, true, 10);
        assert_eq!(grouped.len(), 3);
        let chrome = grouped.iter().find(|p| p.name == "chrome.exe").unwrap();
        assert_eq!(chrome.group_count, 2);
        assert_eq!(chrome.memory_bytes, 1200);
        assert!((chrome.cpu_pct - 12.0).abs() < 0.01);
        assert!((chrome.gpu_pct - 5.0).abs() < 0.01);

        let by_gpu = filter_and_sort(&list, "", Some(ProcessSortColumn::Gpu), true, false, 10);
        assert_eq!(by_gpu[0].pid, 11);

        // Normal (unsorted / 3rd click reset) falls back to alphabetical Name A->Z.
        let normal = filter_and_sort(&list, "", None, false, false, 10);
        assert_eq!(normal[0].name, "chrome.exe");
        assert_eq!(normal[2].name, "code.exe");
        assert_eq!(normal[3].name, "explorer.exe");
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
