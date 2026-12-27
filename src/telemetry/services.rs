use crate::platform::integration::is_elevated;

#[derive(Debug, Clone)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub startup_type: String,
    pub pid: u32,
    pub is_running: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStartupType {
    Automatic,
    Manual,
    Disabled,
}

impl ServiceStartupType {
    pub fn from_index(idx: i32) -> Option<Self> {
        match idx {
            0 => Some(ServiceStartupType::Automatic),
            1 => Some(ServiceStartupType::Manual),
            2 => Some(ServiceStartupType::Disabled),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ServiceStartupType::Automatic => "Automatic",
            ServiceStartupType::Manual => "Manual",
            ServiceStartupType::Disabled => "Disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceFilter {
    #[default]
    All,
    Running,
    Stopped,
}

impl ServiceFilter {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => ServiceFilter::Running,
            2 => ServiceFilter::Stopped,
            _ => ServiceFilter::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceSortColumn {
    DisplayName,
    ServiceName,
    Status,
    StartupType,
    Pid,
}

impl ServiceSortColumn {
    pub fn from_index(idx: i32) -> Option<Self> {
        match idx {
            0 => Some(ServiceSortColumn::DisplayName),
            1 => Some(ServiceSortColumn::ServiceName),
            2 => Some(ServiceSortColumn::Status),
            3 => Some(ServiceSortColumn::StartupType),
            4 => Some(ServiceSortColumn::Pid),
            _ => None,
        }
    }
}

fn status_rank(s: &ServiceEntry) -> u8 {
    if s.is_running {
        3
    } else if s.status.eq_ignore_ascii_case("paused") {
        1
    } else if s.status.eq_ignore_ascii_case("stopped") || s.status.eq_ignore_ascii_case("unknown") {
        0
    } else {
        2
    }
}

pub fn filter_and_sort_services(
    rows: &[ServiceEntry],
    query: &str,
    state_filter: ServiceFilter,
    sort_col: Option<ServiceSortColumn>,
    sort_desc: bool,
) -> Vec<ServiceEntry> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<ServiceEntry> = rows
        .iter()
        .filter(|s| {
            let state_ok = match state_filter {
                ServiceFilter::All => true,
                ServiceFilter::Running => s.is_running,
                ServiceFilter::Stopped => s.status.eq_ignore_ascii_case("stopped"),
            };
            if !state_ok {
                return false;
            }
            if q.is_empty() {
                true
            } else {
                s.name.to_ascii_lowercase().contains(&q)
                    || s.display_name.to_ascii_lowercase().contains(&q)
                    || s.status.to_ascii_lowercase().contains(&q)
                    || s.startup_type.to_ascii_lowercase().contains(&q)
            }
        })
        .cloned()
        .collect();

    out.sort_by(|a, b| {
        let disp_cmp = || {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        };
        let Some(col) = sort_col else {
            return disp_cmp();
        };
        match col {
            ServiceSortColumn::DisplayName => {
                if sort_desc {
                    disp_cmp().reverse()
                } else {
                    disp_cmp()
                }
            }
            ServiceSortColumn::ServiceName => {
                let ord = a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(disp_cmp);
                if sort_desc { ord.reverse() } else { ord }
            }
            ServiceSortColumn::Status => {
                if sort_desc {
                    status_rank(b).cmp(&status_rank(a)).then_with(disp_cmp)
                } else {
                    status_rank(a).cmp(&status_rank(b)).then_with(disp_cmp)
                }
            }
            ServiceSortColumn::StartupType => {
                let ord = a
                    .startup_type
                    .to_ascii_lowercase()
                    .cmp(&b.startup_type.to_ascii_lowercase())
                    .then_with(disp_cmp);
                if sort_desc { ord.reverse() } else { ord }
            }
            ServiceSortColumn::Pid => {
                // Keep active PIDs above inactive (PID == 0 / "—") in both Asc and Desc.
                match (a.pid > 0, b.pid > 0) {
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    (false, false) => disp_cmp(),
                    (true, true) => {
                        if sort_desc {
                            b.pid.cmp(&a.pid).then_with(disp_cmp)
                        } else {
                            a.pid.cmp(&b.pid).then_with(disp_cmp)
                        }
                    }
                }
            }
        }
    });

    out
}

#[cfg(test)]
pub fn filter_services(rows: &[ServiceEntry], query: &str, state_filter: ServiceFilter) -> Vec<ServiceEntry> {
    filter_and_sort_services(rows, query, state_filter, None, false)
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA};
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, EnumServicesStatusExW,
        OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, StartServiceW,
        ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE,
        SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START,
        SERVICE_BOOT_START, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
        SERVICE_DISABLED, SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_PAUSE_PENDING, SERVICE_PAUSED,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
        SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_SYSTEM_START, SERVICE_WIN32,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn status_label(state: u32) -> &'static str {
        if state == SERVICE_RUNNING.0 {
            "Running"
        } else if state == SERVICE_STOPPED.0 {
            "Stopped"
        } else if state == SERVICE_PAUSED.0 {
            "Paused"
        } else if state == SERVICE_START_PENDING.0 {
            "Starting"
        } else if state == SERVICE_STOP_PENDING.0 {
            "Stopping"
        } else if state == SERVICE_PAUSE_PENDING.0 {
            "Pausing"
        } else {
            "Unknown"
        }
    }

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    unsafe fn query_startup_type(scm: SC_HANDLE, name_ptr: PCWSTR) -> &'static str {
        let Ok(svc) = (unsafe { OpenServiceW(scm, name_ptr, SERVICE_QUERY_CONFIG) }) else {
            return "—";
        };
        let _guard = ScHandleGuard(svc);
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
        if needed == 0 || needed > 32 * 1024 {
            return "—";
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                needed,
                &mut needed,
            )
            .is_ok()
        };
        if !ok {
            return "—";
        }
        let cfg = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
        if cfg.dwStartType == SERVICE_AUTO_START {
            "Automatic"
        } else if cfg.dwStartType == SERVICE_DEMAND_START {
            "Manual"
        } else if cfg.dwStartType == SERVICE_DISABLED {
            "Disabled"
        } else if cfg.dwStartType == SERVICE_BOOT_START {
            "Boot"
        } else if cfg.dwStartType == SERVICE_SYSTEM_START {
            "System"
        } else {
            "—"
        }
    }

    pub fn list_services() -> Result<Vec<ServiceEntry>, String> {
        unsafe {
            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)
                .map_err(|e| format!("Failed to open Service Control Manager: {e}"))?;
            let _scm_guard = ScHandleGuard(scm);

            let mut bytes_needed = 0u32;
            let mut count = 0u32;
            let mut resume = 0u32;

            let _ = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                None,
                &mut bytes_needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            );
            if bytes_needed == 0 {
                return Ok(Vec::new());
            }

            let mut out = Vec::new();
            let mut buf = vec![0u8; bytes_needed as usize];
            loop {
                let mut chunk_count = 0u32;
                let mut next_needed = 0u32;
                let res = EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    Some(&mut buf),
                    &mut next_needed,
                    &mut chunk_count,
                    Some(&mut resume),
                    PCWSTR::null(),
                );
                let more = res.is_err() && GetLastError() == ERROR_MORE_DATA;
                if res.is_err() && !more {
                    return Err("Failed to enumerate Windows services.".into());
                }

                let items = std::slice::from_raw_parts(
                    buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                    chunk_count as usize,
                );
                out.reserve(items.len());
                for it in items {
                    let name = if it.lpServiceName.is_null() {
                        String::new()
                    } else {
                        it.lpServiceName.to_string().unwrap_or_default()
                    };
                    if name.is_empty() {
                        continue;
                    }
                    let display_name = if it.lpDisplayName.is_null() {
                        name.clone()
                    } else {
                        it.lpDisplayName
                            .to_string()
                            .unwrap_or_else(|_| name.clone())
                    };
                    let state = it.ServiceStatusProcess.dwCurrentState.0;
                    let startup_type = query_startup_type(scm, PCWSTR(it.lpServiceName.0));
                    out.push(ServiceEntry {
                        name,
                        display_name,
                        status: status_label(state).into(),
                        startup_type: startup_type.into(),
                        pid: it.ServiceStatusProcess.dwProcessId,
                        is_running: state == SERVICE_RUNNING.0,
                    });
                }

                if !more {
                    break;
                }
                if next_needed as usize > buf.len() {
                    buf.resize(next_needed as usize, 0);
                }
            }

            out.sort_by(|a, b| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            });
            Ok(out)
        }
    }

    unsafe fn wait_for_state(svc: SC_HANDLE, target: u32, max_ms: u64) -> bool {
        let start = std::time::Instant::now();
        loop {
            let mut ssp = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            let ok = unsafe {
                QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    Some(std::slice::from_raw_parts_mut(
                        &mut ssp as *mut _ as *mut u8,
                        std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                    )),
                    &mut needed,
                )
                .is_ok()
            };
            if ok && ssp.dwCurrentState.0 == target {
                return true;
            }
            if start.elapsed().as_millis() as u64 >= max_ms {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
    }

    pub fn perform_service_action(name: &str, action: ServiceAction) -> Result<(), String> {
        if !is_elevated() {
            return Err("Administrator rights required to control Windows services.".into());
        }
        let name_w = to_wide(name);
        unsafe {
            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)
                .map_err(|_| {
                    if GetLastError() == ERROR_ACCESS_DENIED {
                        "Access denied opening Service Control Manager.".to_string()
                    } else {
                        "Failed to open Service Control Manager.".to_string()
                    }
                })?;
            let _scm_guard = ScHandleGuard(scm);

            let access = SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS;
            let svc = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), access).map_err(|_| {
                if GetLastError() == ERROR_ACCESS_DENIED {
                    format!("Access denied controlling service '{name}'.")
                } else {
                    format!("Could not open service '{name}'.")
                }
            })?;
            let _svc_guard = ScHandleGuard(svc);

            match action {
                ServiceAction::Start => {
                    StartServiceW(svc, None)
                        .map_err(|e| format!("Failed to start '{name}': {e}"))?;
                    Ok(())
                }
                ServiceAction::Stop => {
                    let mut st = SERVICE_STATUS::default();
                    ControlService(svc, SERVICE_CONTROL_STOP, &mut st)
                        .map_err(|e| format!("Failed to stop '{name}': {e}"))?;
                    Ok(())
                }
                ServiceAction::Restart => {
                    let mut st = SERVICE_STATUS::default();
                    let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
                    let _ = wait_for_state(svc, SERVICE_STOPPED.0, 5000);
                    StartServiceW(svc, None)
                        .map_err(|e| format!("Failed to restart '{name}': {e}"))?;
                    Ok(())
                }
            }
        }
    }
    pub fn set_service_startup_type(
        name: &str,
        startup: ServiceStartupType,
    ) -> Result<(), String> {
        if !is_elevated() {
            return Err("Administrator rights required to change service startup type.".into());
        }
        let name_w = to_wide(name);
        let start_type = match startup {
            ServiceStartupType::Automatic => SERVICE_AUTO_START,
            ServiceStartupType::Manual => SERVICE_DEMAND_START,
            ServiceStartupType::Disabled => SERVICE_DISABLED,
        };
        unsafe {
            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)
                .map_err(|_| "Failed to open Service Control Manager.".to_string())?;
            let _scm_guard = ScHandleGuard(scm);

            let svc =
                OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_CHANGE_CONFIG).map_err(|_| {
                    if GetLastError() == ERROR_ACCESS_DENIED {
                        format!("Access denied changing startup type for '{name}'.")
                    } else {
                        format!("Could not open service '{name}'.")
                    }
                })?;
            let _svc_guard = ScHandleGuard(svc);

            ChangeServiceConfigW(
                svc,
                windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                start_type,
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
            .map_err(|e| format!("Failed to set '{name}' to {}: {e}", startup.label()))?;
            Ok(())
        }
    }
}

pub fn list_services() -> Result<Vec<ServiceEntry>, String> {
    #[cfg(windows)]
    {
        win::list_services()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

pub fn perform_service_action(name: &str, action: ServiceAction) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::perform_service_action(name, action)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, action);
        Err("Service control is Windows-only.".into())
    }
}

pub fn set_service_startup_type(name: &str, startup: ServiceStartupType) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::set_service_startup_type(name, startup)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, startup);
        Err("Service configuration is Windows-only.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_services_by_name_display_and_status() {
        let rows = vec![
            ServiceEntry {
                name: "Spooler".into(),
                display_name: "Print Spooler".into(),
                status: "Running".into(),
                startup_type: "Automatic".into(),
                pid: 1200,
                is_running: true,
            },
            ServiceEntry {
                name: "wuauserv".into(),
                display_name: "Windows Update".into(),
                status: "Stopped".into(),
                startup_type: "Manual".into(),
                pid: 0,
                is_running: false,
            },
        ];
        assert_eq!(filter_services(&rows, "spool", ServiceFilter::All).len(), 1);
        assert_eq!(
            filter_services(&rows, "wuauserv", ServiceFilter::All)[0].display_name,
            "Windows Update"
        );
        assert_eq!(filter_services(&rows, "", ServiceFilter::Running).len(), 1);
        assert_eq!(filter_services(&rows, "", ServiceFilter::Stopped).len(), 1);
        assert_eq!(filter_services(&rows, "", ServiceFilter::All).len(), 2);

        // Status desc puts Running first; asc puts Stopped first.
        let running_first = filter_and_sort_services(
            &rows,
            "",
            ServiceFilter::All,
            Some(ServiceSortColumn::Status),
            true,
        );
        assert_eq!(running_first[0].name, "Spooler");

        let stopped_first = filter_and_sort_services(
            &rows,
            "",
            ServiceFilter::All,
            Some(ServiceSortColumn::Status),
            false,
        );
        assert_eq!(stopped_first[0].name, "wuauserv");

        // PID asc still keeps active PIDs before inactive (0).
        let by_pid = filter_and_sort_services(
            &rows,
            "",
            ServiceFilter::All,
            Some(ServiceSortColumn::Pid),
            false,
        );
        assert_eq!(by_pid[0].pid, 1200);
        assert_eq!(by_pid[1].pid, 0);
    }
}
