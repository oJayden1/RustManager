use crate::config::ActiveTab;

/// Wire commands sent from a secondary instance (e.g. Ctrl+Shift+Esc via IFEO)
/// to the already-running primary instance over the Named Pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcCommand {
    Show(Option<ActiveTab>),
    Quit,
    /// Internal sentinel sent during shutdown to unblock ConnectNamedPipe cleanly.
    ShutdownListener,
}

impl IpcCommand {
    pub fn encode(&self) -> String {
        match self {
            IpcCommand::Show(None) => "SHOW\n".to_string(),
            IpcCommand::Show(Some(tab)) => format!("SHOW:{}\n", tab.as_str()),
            IpcCommand::Quit => "QUIT\n".to_string(),
            IpcCommand::ShutdownListener => "__SHUTDOWN__\n".to_string(),
        }
    }

    pub fn decode(line: &str) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("SHOW") {
            return Some(IpcCommand::Show(None));
        }
        if let Some(rest) = trimmed
            .strip_prefix("SHOW:")
            .or_else(|| trimmed.strip_prefix("show:"))
        {
            return Some(IpcCommand::Show(ActiveTab::parse(rest)));
        }
        if trimmed.eq_ignore_ascii_case("QUIT") {
            return Some(IpcCommand::Quit);
        }
        if trimmed == "__SHUTDOWN__" {
            return Some(IpcCommand::ShutdownListener);
        }
        None
    }
}

pub enum InstanceAcquisition {
    Primary(PrimaryInstance),
    SecondarySent,
}

pub struct PrimaryInstance {
    #[cfg(windows)]
    mutex_handle: windows::Win32::Foundation::HANDLE,
    stopping: std::sync::Arc<std::sync::atomic::AtomicBool>,
    shutdown_sent: bool,
    listener: Option<std::thread::JoinHandle<()>>,
}

fn build_ipc_sddl(user_sid: &str, appcontainer_sid: Option<&str>) -> String {
    let mut sddl = format!("D:(A;;GA;;;{user_sid})(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(ac_sid) = appcontainer_sid {
        sddl.push_str(&format!("(A;;GRGW;;;{ac_sid})"));
    } else {
        // Allow Medium-integrity secondary instances (Explorer/Start Menu/IFEO)
        // to wake a High-integrity (elevated) primary instance of the same user.
        sddl.push_str("S:(ML;;NW;;;ME)");
    }
    sddl
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenAppContainerSid, TokenIsAppContainer, TokenUser,
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateMutexW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
    };
    use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    use crate::app_info::{mutex_name, pipe_name};

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedLocalPtr(*mut c_void);
    impl Drop for OwnedLocalPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0)));
                }
            }
        }
    }

    /// Build a tight security descriptor granting full pipe access to the current user SID
    /// so both elevated and standard instances of the same user can communicate safely.
    fn build_current_user_sd() -> Option<OwnedLocalPtr> {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return None;
            }
            let _token_guard = OwnedHandle(token);

            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed == 0 {
                return None;
            }

            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut c_void),
                needed,
                &mut needed,
            )
            .is_err()
            {
                return None;
            }

            let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_str = PWSTR::null();
            if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str).is_err()
                || sid_str.is_null()
            {
                return None;
            }
            let _sid_guard = OwnedLocalPtr(sid_str.0 as *mut c_void);
            let sid_rust = sid_str.to_string().ok()?;

            // Grant current user full access, plus SYSTEM and Administrators.
            // If running inside an AppContainer (e.g. sandboxed test runs), also grant
            // access strictly to this process's own AppContainer SID.
            let mut appcontainer_sid: Option<String> = None;

            let mut is_ac: u32 = 0;
            let mut ac_flag_len: u32 = 0;
            if GetTokenInformation(
                token,
                TokenIsAppContainer,
                Some(&mut is_ac as *mut u32 as *mut c_void),
                std::mem::size_of::<u32>() as u32,
                &mut ac_flag_len,
            )
            .is_ok()
                && is_ac != 0
            {
                let mut ac_needed = 0u32;
                let _ = GetTokenInformation(token, TokenAppContainerSid, None, 0, &mut ac_needed);
                if ac_needed > 0 {
                    let mut ac_buf = vec![0u8; ac_needed as usize];
                    if GetTokenInformation(
                        token,
                        TokenAppContainerSid,
                        Some(ac_buf.as_mut_ptr() as *mut c_void),
                        ac_needed,
                        &mut ac_needed,
                    )
                    .is_ok()
                    {
                        let ac_info = &*(ac_buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION);
                        if !ac_info.TokenAppContainer.is_invalid() {
                            let mut ac_sid_str = PWSTR::null();
                            if ConvertSidToStringSidW(ac_info.TokenAppContainer, &mut ac_sid_str)
                                .is_ok()
                                && !ac_sid_str.is_null()
                            {
                                let _ac_guard = OwnedLocalPtr(ac_sid_str.0 as *mut c_void);
                                if let Ok(ac_sid) = ac_sid_str.to_string() {
                                    appcontainer_sid = Some(ac_sid);
                                }
                            }
                        }
                    }
                }
            }

            let sddl = build_ipc_sddl(&sid_rust, appcontainer_sid.as_deref());
            let sddl_w = to_wide(&sddl);
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let mut sd_size = 0u32;
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                Some(&mut sd_size),
            )
            .is_ok()
            {
                return Some(OwnedLocalPtr(sd.0));
            }

            // Fallback to DACL-only if applying the mandatory integrity SACL is refused.
            let dacl_only = sddl
                .split_once("S:")
                .map(|(d, _)| d)
                .unwrap_or(sddl.as_str());
            let dacl_w = to_wide(dacl_only);
            let mut sd_fallback = PSECURITY_DESCRIPTOR::default();
            let mut sd_fallback_size = 0u32;
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(dacl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd_fallback,
                Some(&mut sd_fallback_size),
            )
            .ok()?;

            Some(OwnedLocalPtr(sd_fallback.0))
        }
    }

    pub fn try_acquire_mutex() -> Result<(HANDLE, bool), windows::core::Error> {
        let name = to_wide(&mutex_name());
        let sd = build_current_user_sd();
        let sa_storage = sd.as_ref().map(|ptr| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr.0,
            bInheritHandle: false.into(),
        });
        let sa_ptr = sa_storage
            .as_ref()
            .map(|sa| sa as *const SECURITY_ATTRIBUTES);
        unsafe {
            match CreateMutexW(sa_ptr, false, PCWSTR(name.as_ptr())) {
                Ok(handle) => {
                    let already_exists = GetLastError() == ERROR_ALREADY_EXISTS;
                    Ok((handle, already_exists))
                }
                Err(err) => {
                    if GetLastError() == ERROR_ACCESS_DENIED {
                        Ok((HANDLE::default(), true))
                    } else {
                        Err(err)
                    }
                }
            }
        }
    }

    pub fn send_command(cmd: &IpcCommand) -> bool {
        let name = to_wide(&pipe_name());
        for attempt in 0..8 {
            unsafe {
                let res = CreateFileW(
                    PCWSTR(name.as_ptr()),
                    FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                    Default::default(),
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                );
                let pipe = match res {
                    Ok(h) => OwnedHandle(h),
                    Err(_) => {
                        if GetLastError() == ERROR_PIPE_BUSY {
                            let _ = WaitNamedPipeW(PCWSTR(name.as_ptr()), 500);
                            continue;
                        }
                        if attempt < 7 {
                            std::thread::sleep(std::time::Duration::from_millis(40));
                            continue;
                        }
                        return false;
                    }
                };

                // Handshake: primary writes its PID first so we can delegate foreground focus.
                let mut delegated = false;
                let mut pid_buf = [0u8; 32];
                let mut read = 0u32;
                if ReadFile(pipe.0, Some(&mut pid_buf), Some(&mut read), None).is_ok() && read > 0 {
                    if let Ok(s) = std::str::from_utf8(&pid_buf[..read as usize]) {
                        if let Ok(pid) = s.trim().parse::<u32>() {
                            delegated = AllowSetForegroundWindow(pid).is_ok();
                        }
                    }
                }
                if !delegated {
                    let _ = AllowSetForegroundWindow(u32::MAX); // ASFW_ANY fallback
                }

                let payload = cmd.encode();
                let mut written = 0u32;
                let ok = WriteFile(pipe.0, Some(payload.as_bytes()), Some(&mut written), None)
                    .is_ok();
                if ok {
                    let _ = FlushFileBuffers(pipe.0);
                }
                return ok;
            }
        }
        false
    }

    pub fn start_listener(
        stopping: Arc<AtomicBool>,
        on_command: impl Fn(IpcCommand) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        std::thread::Builder::new()
            .name("rustmanager-ipc".into())
            .spawn(move || {
                let name = to_wide(&pipe_name());
                let sd = build_current_user_sd();
                let sa_storage = sd.as_ref().map(|ptr| SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: ptr.0,
                    bInheritHandle: false.into(),
                });
                let sa_ptr = sa_storage
                    .as_ref()
                    .map(|sa| sa as *const SECURITY_ATTRIBUTES);

                let my_pid = unsafe { GetCurrentProcessId() };
                let pid_msg = format!("{my_pid}\n");

                while !stopping.load(Ordering::Relaxed) {
                    let pipe = unsafe {
                        CreateNamedPipeW(
                            PCWSTR(name.as_ptr()),
                            PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                            PIPE_UNLIMITED_INSTANCES,
                            256,
                            256,
                            0,
                            sa_ptr,
                        )
                    };
                    if pipe.is_invalid() {
                        std::thread::sleep(std::time::Duration::from_millis(200));
                        continue;
                    }
                    let _pipe_guard = OwnedHandle(pipe);

                    let connected = unsafe { ConnectNamedPipe(pipe, None) };
                    if connected.is_err() && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                        continue;
                    }

                    // Send our PID so launching instance can call AllowSetForegroundWindow.
                    unsafe {
                        let mut written = 0u32;
                        let _ = WriteFile(
                            pipe,
                            Some(pid_msg.as_bytes()),
                            Some(&mut written),
                            None,
                        );
                    }

                    let mut buf = [0u8; 256];
                    let mut read = 0u32;
                    let ok = unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut read), None) };
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                    }

                    if ok.is_ok() && read > 0 {
                        if let Ok(text) = std::str::from_utf8(&buf[..read as usize]) {
                            if let Some(cmd) = IpcCommand::decode(text) {
                                if cmd == IpcCommand::ShutdownListener {
                                    break;
                                }
                                on_command(cmd);
                            }
                        }
                    }
                }
            })
            .expect("Failed to spawn IPC listener thread")
    }

    pub fn close_handle(handle: HANDLE) {
        if !handle.is_invalid() {
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
    }
}

impl PrimaryInstance {
    pub fn acquire_or_signal(
        cmd_if_secondary: IpcCommand,
    ) -> Result<InstanceAcquisition, String> {
        #[cfg(windows)]
        {
            let (handle, already_exists) =
                win::try_acquire_mutex().map_err(|e| format!("Failed to create mutex: {e}"))?;
            if already_exists {
                win::close_handle(handle);
                let _ = win::send_command(&cmd_if_secondary);
                return Ok(InstanceAcquisition::SecondarySent);
            }
            Ok(InstanceAcquisition::Primary(PrimaryInstance {
                mutex_handle: handle,
                stopping: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                shutdown_sent: false,
                listener: None,
            }))
        }
        #[cfg(not(windows))]
        {
            let _ = cmd_if_secondary;
            Ok(InstanceAcquisition::Primary(PrimaryInstance {
                stopping: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                shutdown_sent: false,
                listener: None,
            }))
        }
    }

    pub fn start_listener(&mut self, on_command: impl Fn(IpcCommand) + Send + 'static) {
        #[cfg(windows)]
        {
            let stopping = std::sync::Arc::clone(&self.stopping);
            self.listener = Some(win::start_listener(stopping, on_command));
        }
        #[cfg(not(windows))]
        {
            let _ = on_command;
        }
    }

    pub fn shutdown(&mut self) {
        if self.shutdown_sent {
            return;
        }
        self.shutdown_sent = true;
        self.stopping.store(true, std::sync::atomic::Ordering::Relaxed);
        #[cfg(windows)]
        {
            if self.listener.is_some() {
                let _ = win::send_command(&IpcCommand::ShutdownListener);
            }
            if let Some(handle) = self.listener.take() {
                let _ = handle.join();
            }
        }
    }

    #[cfg(windows)]
    pub fn send_external(cmd: &IpcCommand) -> bool {
        win::send_command(cmd)
    }

    #[cfg(not(windows))]
    pub fn send_external(_cmd: &IpcCommand) -> bool {
        false
    }
}

impl Drop for PrimaryInstance {
    fn drop(&mut self) {
        self.shutdown();
        #[cfg(windows)]
        {
            win::close_handle(self.mutex_handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_wire_commands() {
        for cmd in [
            IpcCommand::Show(None),
            IpcCommand::Show(Some(ActiveTab::Performance)),
            IpcCommand::Show(Some(ActiveTab::Services)),
            IpcCommand::Quit,
            IpcCommand::ShutdownListener,
        ] {
            let enc = cmd.encode();
            assert_eq!(IpcCommand::decode(&enc), Some(cmd));
        }
        assert_eq!(IpcCommand::decode("GARBAGE"), None);
    }

    #[test]
    fn builds_sddl_with_medium_integrity_label_for_desktop() {
        let desktop = build_ipc_sddl("S-1-5-21-1-2-3-1001", None);
        assert!(desktop.contains("(A;;GA;;;S-1-5-21-1-2-3-1001)"));
        assert!(desktop.contains("S:(ML;;NW;;;ME)"));

        let ac = build_ipc_sddl("S-1-5-21-1-2-3-1001", Some("S-1-15-2-99"));
        assert!(ac.contains("(A;;GRGW;;;S-1-15-2-99)"));
        assert!(!ac.contains("S:(ML;;NW;;;ME)"));
    }
}
