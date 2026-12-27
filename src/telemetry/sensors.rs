use std::collections::VecDeque;

pub const HISTORY_LEN: usize = 60;

#[derive(Debug, Clone)]
pub struct RingHistory {
    samples: VecDeque<f32>,
}

impl RingHistory {
    pub fn new() -> Self {
        let mut samples = VecDeque::with_capacity(HISTORY_LEN);
        samples.resize(HISTORY_LEN, 0.0);
        Self { samples }
    }

    pub fn push(&mut self, value: f32) {
        if self.samples.len() >= HISTORY_LEN {
            self.samples.pop_front();
        }
        self.samples.push_back(value.clamp(0.0, 100.0));
    }

    pub fn samples(&self) -> Vec<f32> {
        self.samples.iter().copied().collect()
    }

    #[cfg(test)]
    pub fn as_slice_vec(&self) -> Vec<f32> {
        self.samples()
    }
}

/// Builds `(line_path, fill_path)` spanning the full `[0..width]` x `[0..height]` chart area.
/// Using the viewport's exact logical `(width, height)` prevents Slint `Path` from letterboxing
/// the graph into a centered `1:1` square.
pub fn build_svg_paths(samples: &[f32], width: f32, height: f32) -> (String, String) {
    use std::fmt::Write;
    let w = width.max(10.0);
    let h = height.max(10.0);
    let len = samples.len();
    if len < 2 {
        let line = format!("M 0.0 {h:.1} L {w:.1} {h:.1}");
        let fill = format!("{line} L {w:.1} {h:.1} L 0.0 {h:.1} Z");
        return (line, fill);
    }

    // Small vertical inset keeps the 0% and 100% strokes crisp without clipping against borders.
    let pad = 1.5f32.min(h * 0.05);
    let usable_h = (h - pad * 2.0).max(1.0);
    let denom = (len - 1) as f32;
    let mut line = String::with_capacity(len * 16);
    for (i, &val) in samples.iter().enumerate() {
        let x = (i as f32 / denom) * w;
        let pct = val.clamp(0.0, 100.0) / 100.0;
        let y = (h - pad) - pct * usable_h;
        if i == 0 {
            let _ = write!(line, "M {x:.1} {y:.1}");
        } else {
            let _ = write!(line, " L {x:.1} {y:.1}");
        }
    }

    let mut fill = String::with_capacity(line.len() + 36);
    fill.push_str(&line);
    let _ = write!(fill, " L {w:.1} {h:.1} L 0.0 {h:.1} Z");
    (line, fill)
}

#[derive(Debug, Clone)]
pub struct DriveTemp {
    pub name: String,
    pub temp_c: i32,
}

#[derive(Debug, Clone)]
pub struct GpuSnapshot {
    pub name: String,
    pub vendor: String,
    pub util_pct: f32,
    pub vram_used_bytes: u64,
    pub vram_total_bytes: u64,
    pub temp_c: Option<f32>,
    pub hotspot_temp_c: Option<f32>,
    pub core_clock_mhz: Option<u32>,
    pub mem_clock_mhz: Option<u32>,
    pub power_watts: Option<f32>,
    pub fan_pct: Option<u32>,
    pub fan_rpm: Option<u32>,
    pub nvml_active: bool,
}

impl Default for GpuSnapshot {
    fn default() -> Self {
        Self {
            name: "No GPU Detected".into(),
            vendor: String::new(),
            util_pct: 0.0,
            vram_used_bytes: 0,
            vram_total_bytes: 0,
            temp_c: None,
            hotspot_temp_c: None,
            core_clock_mhz: None,
            mem_clock_mhz: None,
            power_watts: None,
            fan_pct: None,
            fan_rpm: None,
            nvml_active: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PerfSnapshot {
    // CPU
    pub cpu_brand: String,
    pub cpu_util_pct: f32,
    pub cpu_clock_ghz: Option<f32>,
    pub cpu_base_ghz: Option<f32>,
    pub cpu_temp_c: Option<f32>,
    pub cpu_power_w: Option<f32>,
    pub cpu_temp_source: String,
    pub cpu_sensor_status: String,
    pub cpu_cores_logical: usize,
    pub cpu_cores_physical: usize,
    pub process_count: usize,
    pub threads_count: usize,
    pub handles_count: usize,
    pub uptime_secs: u64,
    pub cpu_samples: Vec<f32>,
    pub cpu_per_core: Vec<f32>,

    // Memory
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub mem_avail_bytes: u64,
    pub mem_commit_used_bytes: u64,
    pub mem_commit_total_bytes: u64,
    pub mem_speed_mts: Option<u32>,
    pub mem_util_pct: f32,
    pub mem_samples: Vec<f32>,

    // Dual-GPU separated cleanly (GPU 0 = integrated / primary, GPU 1 = discrete when present)
    pub gpu0: GpuSnapshot,
    pub gpu0_samples: Vec<f32>,
    pub gpu1: Option<GpuSnapshot>,
    pub gpu1_samples: Vec<f32>,

    // Disk + NVMe temperatures
    pub disk_active_pct: f32,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub drive_temps: Vec<DriveTemp>,
    pub disk_samples: Vec<f32>,

    // Network
    pub net_adapter_name: String,
    pub net_ip_v4: String,
    pub net_recv_bps: u64,
    pub net_send_bps: u64,
    pub net_samples: Vec<f32>,
    pub net_raw_mbps_samples: Vec<f32>,
    pub net_max_label: String,

    // Sensor backend diagnostics
    pub pawnio_detected: bool,
    pub hwinfo_active: bool,
}

#[derive(Debug, Clone, Default)]
struct CpuAuxReading {
    temp_c: Option<f32>,
    power_w: Option<f32>,
    clock_mhz: Option<f32>,
    ssd_temp_c: Option<f32>,
    gpu_hotspot_c: Option<f32>,
    gpu_fan_rpm: Option<u32>,
    source: &'static str,
}

#[cfg(windows)]
mod win_sensors {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use windows::core::{w, Interface, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
        DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL,
        DXGI_QUERY_VIDEO_MEMORY_INFO,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    const RPC_C_AUTHN_WINNT: u32 = 10;
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows::Win32::System::Memory::{
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualQuery, FILE_MAP_READ,
        MEMORY_BASIC_INFORMATION,
    };
    use windows::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhGetFormattedCounterValue, PdhOpenQueryW, PDH_FMT_COUNTERVALUE,
        PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
    };
    use windows::Win32::System::Power::{CallNtPowerInformation, ProcessorInformation};
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows::Win32::System::Registry::{
        RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_READ,
    };
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Variant::VariantClear;
    use windows::Win32::System::Wmi::{
        IWbemLocator, IWbemServices, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
        WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE,
    };

    /// Win32 StorageDeviceTemperatureProperty (value 50) + descriptors for direct NVMe/SSD temps.
    const STORAGE_DEVICE_TEMPERATURE_PROPERTY: u32 = 50;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StorageTemperatureInfo {
        index: u16,
        temperature: i16,
        over_threshold: i16,
        under_threshold: i16,
        over_threshold_changable: u8,
        under_threshold_changable: u8,
        event_generated: u8,
        reserved0: u8,
        reserved1: u32,
    }

    #[repr(C)]
    struct StorageTemperatureDataDescriptor {
        version: u32,
        size: u32,
        critical_temperature: i16,
        warning_temperature: i16,
        info_count: u16,
        reserved0: [u8; 2],
        reserved1: [u32; 2],
        temperature_info: [StorageTemperatureInfo; 4],
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProcessorPowerInformation {
        number: u32,
        max_mhz: u32,
        current_mhz: u32,
        mhz_limit: u32,
        max_idle_state: u32,
        current_idle_state: u32,
    }

    pub fn read_perf_counts() -> (usize, usize, usize) {
        unsafe {
            let mut info = PERFORMANCE_INFORMATION {
                cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
                ..Default::default()
            };
            if GetPerformanceInfo(&mut info, info.cb).is_ok() {
                (
                    info.ProcessCount as usize,
                    info.ThreadCount as usize,
                    info.HandleCount as usize,
                )
            } else {
                (0, 0, 0)
            }
        }
    }

    /// Reads configured DDR/LPDDR memory speed (MT/s) from SMBIOS Type 17 via GetSystemFirmwareTable.
    pub fn read_memory_speed_mts() -> Option<u32> {
        use windows::Win32::System::SystemInformation::{
            GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER,
        };
        const RSMB: FIRMWARE_TABLE_PROVIDER = FIRMWARE_TABLE_PROVIDER(0x5253_4D42); // 'RSMB'
        unsafe {
            let size = GetSystemFirmwareTable(RSMB, 0, None);
            if size < 8 || size > 128 * 1024 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let written = GetSystemFirmwareTable(RSMB, 0, Some(&mut buf));
            if written < 8 {
                return None;
            }
            parse_smbios_memory_speed(&buf[8..written as usize])
        }
    }

    /// Reads primary active network adapter friendly name & IPv4 address via GetAdaptersAddresses.
    pub fn read_primary_network_info() -> (String, String) {
        use windows::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
            GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

        unsafe {
            let mut size = 16 * 1024u32;
            let mut buf = vec![0u8; size as usize];
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let mut ret = GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
            if ret == 111 && size <= 256 * 1024 {
                buf.resize(size as usize, 0);
                ret = GetAdaptersAddresses(
                    AF_INET.0 as u32,
                    flags,
                    None,
                    Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut size,
                );
            }
            if ret != 0 {
                return ("All adapters".into(), "—".into());
            }

            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = &*cur;
                // IfOperStatusUp == 1, skip loopback (IfType == 24).
                if a.OperStatus.0 == 1 && a.IfType != 24 && !a.FirstUnicastAddress.is_null() {
                    let ua = &*a.FirstUnicastAddress;
                    let sockaddr = ua.Address.lpSockaddr;
                    if !sockaddr.is_null() && (*sockaddr).sa_family == AF_INET {
                        let sin = &*(sockaddr as *const SOCKADDR_IN);
                        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        let ip = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
                        if !ip.starts_with("169.254.") {
                            let name = if a.FriendlyName.is_null() {
                                "Network".into()
                            } else {
                                a.FriendlyName.to_string().unwrap_or_else(|_| "Network".into())
                            };
                            return (name, ip);
                        }
                    }
                }
                cur = a.Next;
            }
            ("Disconnected".into(), "—".into())
        }
    }

    // ---- 1. Memory via GlobalMemoryStatusEx ----
    pub fn read_memory() -> (u64, u64, u64, u64, u64, f32) {
        unsafe {
            let mut ms = MEMORYSTATUSEX {
                dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            if GlobalMemoryStatusEx(&mut ms).is_ok() {
                let total = ms.ullTotalPhys;
                let avail = ms.ullAvailPhys;
                let used = total.saturating_sub(avail);
                let commit_total = ms.ullTotalPageFile;
                let commit_used = commit_total.saturating_sub(ms.ullAvailPageFile);
                let pct = if total > 0 {
                    (used as f64 / total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                (used, total, avail, commit_used, commit_total, pct)
            } else {
                (0, 0, 0, 0, 0, 0.0)
            }
        }
    }

    // ---- 2. CPU Base/Current MHz via CallNtPowerInformation ----
    pub fn read_cpu_power_mhz(logical_count: usize) -> (Option<f32>, Option<f32>) {
        let count = logical_count.max(1);
        let mut buf = vec![0u8; count * std::mem::size_of::<ProcessorPowerInformation>()];
        let status = unsafe {
            CallNtPowerInformation(
                ProcessorInformation,
                None,
                0,
                Some(buf.as_mut_ptr() as *mut c_void),
                buf.len() as u32,
            )
        };
        if status.0 != 0 {
            return (None, None);
        }
        let info = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const ProcessorPowerInformation, count)
        };
        let max_mhz = info.iter().map(|i| i.max_mhz).max().unwrap_or(0);
        let avg_cur =
            info.iter().map(|i| i.current_mhz as f64).sum::<f64>() / count as f64;
        let base = if max_mhz > 100 {
            Some(max_mhz as f32 / 1000.0)
        } else {
            None
        };
        let cur = if avg_cur > 100.0 {
            Some(avg_cur as f32 / 1000.0)
        } else {
            None
        };
        (cur, base)
    }

    // ---- 3. PawnIO IntelMSR Reader (namazso.PawnIO — zero bundled drivers!) ----
    // Strictly read-only: only invokes `ioctl_read_msr` for Package Temp & RAPL Package Power.
    const PAWNIO_DEVICE_TYPE: u32 = 41394; // 0xA1B2
    const IOCTL_PIO_LOAD_BINARY: u32 = (PAWNIO_DEVICE_TYPE << 16) | (0x821 << 2);
    const IOCTL_PIO_EXECUTE_FN: u32 = (PAWNIO_DEVICE_TYPE << 16) | (0x841 << 2);
    const PAWNIO_FN_NAME_LEN: usize = 32;

    // Intel 13th Gen (Core i5-13420H) read-only MSR addresses
    const MSR_TEMPERATURE_TARGET: u64 = 0x1A2;
    const IA32_PACKAGE_THERM_STATUS: u64 = 0x1B1;
    const MSR_RAPL_POWER_UNIT: u64 = 0x606;
    const MSR_PKG_ENERGY_STATUS: u64 = 0x611;

    pub fn detect_pawnio() -> bool {
        unsafe {
            let dev = CreateFileW(
                w!(r"\\.\PawnIO"),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            );
            if let Ok(h) = dev {
                let _ = CloseHandle(h);
                return true;
            }
            let mut key = Default::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services\PawnIO"),
                None,
                KEY_READ,
                &mut key,
            )
            .is_ok()
            {
                let _ = windows::Win32::System::Registry::RegCloseKey(key);
                return true;
            }
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\PawnIO"),
                None,
                KEY_READ,
                &mut key,
            )
            .is_ok()
            {
                let _ = windows::Win32::System::Registry::RegCloseKey(key);
                return true;
            }
        }
        std::path::Path::new(r"C:\Program Files\PawnIO\PawnIO.sys").exists()
    }

    fn read_pawnio_install_dir() -> Option<std::path::PathBuf> {
        use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ};
        let mut buf = [0u16; 260];
        let mut size = (buf.len() * 2) as u32;
        let ok = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\PawnIO"),
                w!("Install_Dir"),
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
        let s = String::from_utf16_lossy(&buf[..len]);
        let trimmed = s.trim_end_matches('\0').trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(trimmed))
        }
    }

    fn find_intel_msr_module() -> Option<std::path::PathBuf> {
        let mut candidates = vec![
            std::path::PathBuf::from(r"C:\Program Files\PawnIO\IntelMSR.bin"),
            std::path::PathBuf::from(r"C:\Program Files\PawnIO\modules\IntelMSR.bin"),
        ];
        if let Some(dir) = read_pawnio_install_dir() {
            candidates.push(dir.join("IntelMSR.bin"));
            candidates.push(dir.join("modules").join("IntelMSR.bin"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join("IntelMSR.bin"));
                candidates.push(parent.join("modules").join("IntelMSR.bin"));
            }
        }
        candidates.into_iter().find(|p| p.is_file())
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PawnIoState {
        Active,
        NeedsAdmin,
        MissingModule,
        NotInstalled,
        IoError,
    }

    impl PawnIoState {
        pub fn status_detail(self) -> &'static str {
            match self {
                PawnIoState::Active => "Sensors: PawnIO (IntelMSR)",
                PawnIoState::NeedsAdmin => "Sensors: Unavailable (PawnIO needs Admin)",
                PawnIoState::MissingModule => "Sensors: Unavailable (IntelMSR.bin missing)",
                PawnIoState::NotInstalled => "Sensors: Unavailable (PawnIO not installed)",
                PawnIoState::IoError => "Sensors: Unavailable (PawnIO IOCTL error)",
            }
        }
    }

    pub struct PawnIoIntelReader {
        handle: Option<windows::Win32::Foundation::HANDLE>,
        tj_max: i32,
        energy_unit: f64,
        last_energy: Option<(u32, std::time::Instant)>,
        consecutive_failures: u32,
        state: PawnIoState,
        disabled: bool,
    }

    impl PawnIoIntelReader {
        fn inactive(state: PawnIoState) -> Self {
            Self {
                handle: None,
                tj_max: 100,
                energy_unit: 0.0,
                last_energy: None,
                consecutive_failures: 0,
                state,
                disabled: true,
            }
        }

        pub fn new() -> Self {
            let installed = detect_pawnio();
            if !installed {
                return Self::inactive(PawnIoState::NotInstalled);
            }
            // Opening \\.\PawnIO requires administrator elevation.
            if !crate::platform::integration::is_elevated() {
                return Self::inactive(PawnIoState::NeedsAdmin);
            }

            let Some(module_path) = find_intel_msr_module() else {
                return Self::inactive(PawnIoState::MissingModule);
            };

            let Ok(module_bytes) = std::fs::read(&module_path) else {
                return Self::inactive(PawnIoState::MissingModule);
            };

            unsafe {
                let Ok(handle) = CreateFileW(
                    w!(r"\\.\PawnIO"),
                    FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    Default::default(),
                    None,
                ) else {
                    return Self::inactive(PawnIoState::IoError);
                };

                if handle == INVALID_HANDLE_VALUE {
                    return Self::inactive(PawnIoState::IoError);
                }

                // Load user-installed IntelMSR.bin into PawnIO sandbox.
                let mut returned = 0u32;
                let loaded = DeviceIoControl(
                    handle,
                    IOCTL_PIO_LOAD_BINARY,
                    Some(module_bytes.as_ptr() as *const c_void),
                    module_bytes.len() as u32,
                    None,
                    0,
                    Some(&mut returned),
                    None,
                )
                .is_ok();

                if !loaded {
                    let _ = CloseHandle(handle);
                    return Self::inactive(PawnIoState::IoError);
                }

                let mut reader = Self {
                    handle: Some(handle),
                    tj_max: 100,
                    energy_unit: 0.0,
                    last_energy: None,
                    consecutive_failures: 0,
                    state: PawnIoState::Active,
                    disabled: false,
                };

                // Prime TjMax (MSR 0x1A2) and RAPL energy unit (MSR 0x606).
                if let Some(target) = reader.read_msr(MSR_TEMPERATURE_TARGET) {
                    let raw_tj = ((target >> 16) & 0xFF) as i32;
                    if (60..=115).contains(&raw_tj) {
                        reader.tj_max = raw_tj;
                    }
                }
                if let Some(unit_msr) = reader.read_msr(MSR_RAPL_POWER_UNIT) {
                    let exp = ((unit_msr >> 8) & 0x1F) as i32;
                    let unit = 0.5_f64.powi(exp);
                    if unit.is_finite() && unit > 0.0 {
                        reader.energy_unit = unit;
                    }
                }

                reader
            }
        }

        pub fn is_active(&self) -> bool {
            !self.disabled && self.handle.is_some()
        }

        pub fn state(&self) -> PawnIoState {
            self.state
        }

        /// Executes strictly read-only `ioctl_read_msr(msr)` via PawnIO.
        fn read_msr(&self, msr: u64) -> Option<u64> {
            let handle = self.handle?;
            let mut in_buf = [0u8; PAWNIO_FN_NAME_LEN + 8];
            let fn_name = b"ioctl_read_msr";
            in_buf[..fn_name.len()].copy_from_slice(fn_name);
            in_buf[PAWNIO_FN_NAME_LEN..PAWNIO_FN_NAME_LEN + 8]
                .copy_from_slice(&msr.to_le_bytes());

            let mut out_val = 0u64;
            let mut returned = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_PIO_EXECUTE_FN,
                    Some(in_buf.as_ptr() as *const c_void),
                    in_buf.len() as u32,
                    Some(&mut out_val as *mut u64 as *mut c_void),
                    std::mem::size_of::<u64>() as u32,
                    Some(&mut returned),
                    None,
                )
                .is_ok()
            };
            if ok && returned >= 8 {
                Some(out_val)
            } else {
                None
            }
        }

        pub fn try_read(&mut self) -> Option<CpuAuxReading> {
            if !self.is_active() {
                return None;
            }

            let mut temp_c = None;
            if let Some(therm) = self.read_msr(IA32_PACKAGE_THERM_STATUS) {
                let valid = (therm >> 31) & 1 == 1;
                if valid {
                    let delta = ((therm >> 16) & 0x7F) as i32;
                    let c = (self.tj_max - delta) as f32;
                    if (5.0..=125.0).contains(&c) {
                        temp_c = Some(c);
                    }
                }
            }

                    let mut power_w = None;
            if self.energy_unit > 0.0 {
                if let Some(energy_msr) = self.read_msr(MSR_PKG_ENERGY_STATUS) {
                    let ticks = (energy_msr & 0xFFFF_FFFF) as u32;
                    let now = std::time::Instant::now();
                    if let Some((prev_ticks, prev_time)) = self.last_energy {
                        let dt = now.duration_since(prev_time).as_secs_f64();
                        if dt >= 0.1 {
                            let delta = ticks.wrapping_sub(prev_ticks) as f64;
                            let watts = (delta * self.energy_unit / dt) as f32;
                            if watts.is_finite() && (0.1..=250.0).contains(&watts) {
                                power_w = Some(watts);
                            }
                        }
                    }
                    self.last_energy = Some((ticks, now));
                }
            }

            if temp_c.is_some() || power_w.is_some() {
                self.consecutive_failures = 0;
                Some(CpuAuxReading {
                    temp_c,
                    power_w,
                    clock_mhz: None,
                    ssd_temp_c: None,
                    gpu_hotspot_c: None,
                    gpu_fan_rpm: None,
                    source: "PawnIO",
                })
            } else {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= 5 {
                    self.disabled = true;
                    self.state = PawnIoState::IoError;
                    if let Some(h) = self.handle.take() {
                        unsafe {
                            let _ = CloseHandle(h);
                        }
                    }
                }
                None
            }
        }
    }

    impl Drop for PawnIoIntelReader {
        fn drop(&mut self) {
            if let Some(h) = self.handle.take() {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    // ---- 4. HWiNFO Shared Memory Reader (Global\HWiNFO_SENS_SM2) ----
    const HWINFO_MAGIC: u32 = 0x5369_5748; // "HWiS"
    const SENSOR_TYPE_TEMP: u32 = 1;
    const SENSOR_TYPE_CLOCK: u32 = 6;
    const SENSOR_TYPE_POWER: u32 = 5;

    #[repr(C, packed)]
    struct HwinfoHeader {
        magic: u32,
        version: u32,
        revision: u32,
        poll_time: i64,
        offset_sensor_section: u32,
        size_sensor_element: u32,
        num_sensor_elements: u32,
        offset_reading_section: u32,
        size_reading_element: u32,
        num_reading_elements: u32,
    }

    #[repr(C, packed)]
    struct HwinfoReadingHeader {
        reading_type: u32,
        sensor_index: u32,
        reading_id: u32,
        label_orig: [u8; 128],
        label_user: [u8; 128],
        unit: [u8; 16],
        value: f64,
        value_min: f64,
        value_max: f64,
        value_avg: f64,
    }

    fn cstr_bytes(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }

    pub fn try_read_hwinfo() -> Option<CpuAuxReading> {
        unsafe {
            let mapping = OpenFileMappingW(
                FILE_MAP_READ.0,
                false,
                w!(r"Global\HWiNFO_SENS_SM2"),
            )
            .ok()?;
            let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
            if view.Value.is_null() {
                let _ = CloseHandle(mapping);
                return None;
            }

            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let vq_len = VirtualQuery(
                Some(view.Value),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            let region_size = if vq_len != 0 { mbi.RegionSize } else { 0 };
            if region_size < std::mem::size_of::<HwinfoHeader>() {
                let _ = UnmapViewOfFile(view);
                let _ = CloseHandle(mapping);
                return None;
            }

            let base = view.Value as *const u8;
            let hdr = &*(base as *const HwinfoHeader);
            let start = hdr.offset_reading_section as usize;
            let stride = hdr.size_reading_element as usize;
            let num = hdr.num_reading_elements as usize;
            let end_offset = start.saturating_add(num.saturating_mul(stride));
            let result = if hdr.magic == HWINFO_MAGIC
                && stride >= std::mem::size_of::<HwinfoReadingHeader>()
                && num > 0
                && num <= 8192
                && end_offset <= region_size
            {
                let mut out = CpuAuxReading {
                    source: "HWiNFO",
                    ..Default::default()
                };

                for i in 0..num {
                    let entry_ptr = base.add(start + i * stride) as *const HwinfoReadingHeader;
                    let r = ptr::read_unaligned(entry_ptr);
                    let label = cstr_bytes(&r.label_orig).to_ascii_lowercase();
                    let val = r.value as f32;
                    if !val.is_finite() {
                        continue;
                    }

                    match r.reading_type {
                        SENSOR_TYPE_TEMP if (5.0..=125.0).contains(&val) => {
                            if out.temp_c.is_none()
                                && (label.contains("cpu package")
                                    || label.contains("cpu (tctl/tdie)")
                                    || label.contains("cpu die")
                                    || label == "core max"
                                    || label.contains("cpu core"))
                            {
                                out.temp_c = Some(val);
                            } else if out.gpu_hotspot_c.is_none()
                                && (label.contains("gpu hot spot")
                                    || label.contains("gpu hotspot"))
                            {
                                out.gpu_hotspot_c = Some(val);
                            } else if out.ssd_temp_c.is_none()
                                && (label.contains("drive temperature")
                                    || label.contains("composite temperature"))
                            {
                                out.ssd_temp_c = Some(val);
                            }
                        }
                        3 if (100.0..=12000.0).contains(&val) => {
                            // SENSOR_TYPE_FAN
                            if out.gpu_fan_rpm.is_none() && label.contains("gpu fan") {
                                out.gpu_fan_rpm = Some(val.round() as u32);
                            }
                        }
                        SENSOR_TYPE_POWER if (0.5..=600.0).contains(&val) => {
                            if out.power_w.is_none()
                                && (label.contains("cpu package power")
                                    || label.contains("cpu package")
                                    || label.contains("package power"))
                            {
                                out.power_w = Some(val);
                            }
                        }
                        SENSOR_TYPE_CLOCK if (100.0..=9000.0).contains(&val) => {
                            if out.clock_mhz.is_none()
                                && (label.contains("core clocks (avg)")
                                    || label.contains("core 0 clock"))
                            {
                                out.clock_mhz = Some(val);
                            }
                        }
                        _ => {}
                    }
                }

                if out.temp_c.is_some()
                    || out.power_w.is_some()
                    || out.ssd_temp_c.is_some()
                    || out.gpu_hotspot_c.is_some()
                    || out.gpu_fan_rpm.is_some()
                {
                    Some(out)
                } else {
                    None
                }
            } else {
                None
            };

            let _ = UnmapViewOfFile(view);
            let _ = CloseHandle(mapping);
            result
        }
    }

    // ---- 5. Lazy Read-only WMI Thermal Zone Fallback (root\wmi) ----
    pub struct WmiThermalFallback {
        services: Option<IWbemServices>,
        initialized: bool,
        disabled: bool,
        com_initialized: bool,
    }

    impl WmiThermalFallback {
        pub fn new() -> Self {
            Self {
                services: None,
                initialized: false,
                disabled: false,
                com_initialized: false,
            }
        }

        fn ensure_connected(&mut self) -> Option<&IWbemServices> {
            if self.disabled {
                return None;
            }
            if !self.initialized {
                self.initialized = true;
                unsafe {
                    let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
                    self.com_initialized = hr.is_ok();
                    let Ok(locator): windows::core::Result<IWbemLocator> =
                        CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
                    else {
                        self.disabled = true;
                        return None;
                    };

                    let ns = windows::core::BSTR::from(r"ROOT\WMI");
                    let Ok(services) = locator.ConnectServer(
                        &ns,
                        &windows::core::BSTR::new(),
                        &windows::core::BSTR::new(),
                        &windows::core::BSTR::new(),
                        0,
                        &windows::core::BSTR::new(),
                        None,
                    ) else {
                        self.disabled = true;
                        return None;
                    };

                    let _ = CoSetProxyBlanket(
                        &services,
                        RPC_C_AUTHN_WINNT,
                        0,
                        PCWSTR::null(),
                        RPC_C_AUTHN_LEVEL_CALL,
                        RPC_C_IMP_LEVEL_IMPERSONATE,
                        None,
                        EOAC_NONE,
                    );
                    self.services = Some(services);
                }
            }
            self.services.as_ref()
        }

        fn drop_connection(&mut self) {
            self.services = None;
            self.disabled = true;
        }

        pub fn read_temp_c(&mut self) -> Option<f32> {
            let services = self.ensure_connected()?;
            let result = unsafe {
                let lang = windows::core::BSTR::from("WQL");
                let query = windows::core::BSTR::from(
                    "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature",
                );
                let enumerator = match services.ExecQuery(
                    &lang,
                    &query,
                    WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                    None,
                ) {
                    Ok(e) => e,
                    Err(_) => {
                        self.drop_connection();
                        return None;
                    }
                };

                let mut objs = [None; 1];
                let mut returned = 0u32;
                if enumerator
                    .Next(WBEM_INFINITE, &mut objs, &mut returned)
                    .is_err()
                    || returned == 0
                {
                    // Drop COM resources so unsupported systems stop holding WMI handles.
                    self.drop_connection();
                    return None;
                }

                let obj = objs[0].as_ref()?;
                let mut val = Default::default();
                if obj
                    .Get(w!("CurrentTemperature"), 0, &mut val, None, None)
                    .is_err()
                {
                    self.drop_connection();
                    return None;
                }
                let raw = val.Anonymous.Anonymous.Anonymous.ulVal;
                let _ = VariantClear(&mut val);
                if raw == 0 {
                    return None;
                }
                let celsius = (raw as f32 / 10.0) - 273.15;
                if (5.0..=125.0).contains(&celsius) {
                    Some(celsius)
                } else {
                    None
                }
            };
            result
        }
    }

    impl Drop for WmiThermalFallback {
        fn drop(&mut self) {
            self.services = None;
            if self.com_initialized {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    // ---- 6. Direct NVMe / SSD Temperatures via DeviceIoControl ----
    pub fn read_drive_temperatures() -> Vec<DriveTemp> {
        let mut results = Vec::new();
        for idx in 0..8u32 {
            let path = format!(r"\\.\PhysicalDrive{idx}");
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                let Ok(handle) = CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    0, // Metadata-only query (often works without admin!)
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    Default::default(),
                    None,
                ) else {
                    continue;
                };
                if handle == INVALID_HANDLE_VALUE {
                    continue;
                }

                // Query temperature via StorageDeviceTemperatureProperty (50)
                let query = STORAGE_PROPERTY_QUERY {
                    PropertyId: windows::Win32::System::Ioctl::STORAGE_PROPERTY_ID(
                        STORAGE_DEVICE_TEMPERATURE_PROPERTY as i32,
                    ),
                    QueryType: PropertyStandardQuery,
                    AdditionalParameters: [0],
                };
                let mut out_buf = [0u8; 256];
                let mut bytes_returned = 0u32;
                let ok = DeviceIoControl(
                    handle,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    Some(&query as *const _ as *const c_void),
                    std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                    Some(out_buf.as_mut_ptr() as *mut c_void),
                    out_buf.len() as u32,
                    Some(&mut bytes_returned),
                    None,
                )
                .is_ok();

                let min_bytes = 24 + std::mem::size_of::<StorageTemperatureInfo>();
                if ok && bytes_returned as usize >= min_bytes {
                    let desc = &*(out_buf.as_ptr() as *const StorageTemperatureDataDescriptor);
                    if desc.info_count > 0 {
                        let temp = desc.temperature_info[0].temperature as i32;
                        if (0..=115).contains(&temp) {
                            let name = query_drive_model(handle)
                                .unwrap_or_else(|| format!("Drive {idx}"));
                            results.push(DriveTemp { name, temp_c: temp });
                        }
                    }
                }

                let _ = CloseHandle(handle);
            }
        }
        results
    }

    unsafe fn query_drive_model(handle: windows::Win32::Foundation::HANDLE) -> Option<String> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = [0u8; 512];
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some(&query as *const _ as *const c_void),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                Some(buf.as_mut_ptr() as *mut c_void),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
            .ok()?;
            if (returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
                return None;
            }
            let desc = &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR);
            let offset = desc.ProductIdOffset as usize;
            if offset == 0 || offset >= returned as usize {
                return None;
            }
            let slice = &buf[offset..returned as usize];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            let name = String::from_utf8_lossy(&slice[..end]).trim().to_string();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        }
    }

    // ---- 7. DXGI Adapter + VRAM (cached factory, integrated vs discrete separated) ----
    #[derive(Debug, Clone)]
    pub struct DxgiGpuInfo {
        pub name: String,
        pub vendor: String,
        pub vendor_id: u32,
        pub luid_high: i32,
        pub luid_low: u32,
        pub vram_used_bytes: u64,
        pub vram_total_bytes: u64,
        pub dedicated_bytes: u64,
    }

    pub fn create_dxgi_factory() -> Option<IDXGIFactory1> {
        unsafe { CreateDXGIFactory1().ok() }
    }

    pub fn read_dxgi_gpus(factory: &IDXGIFactory1) -> Vec<DxgiGpuInfo> {
        const INTEGRATED_DEDICATED_THRESHOLD: u64 = 256 * 1024 * 1024;
        let mut gpus = Vec::new();
        unsafe {
            let mut idx = 0u32;
            while let Ok(adapter) = factory.EnumAdapters1(idx) {
                idx += 1;
                let Ok(desc) = adapter.GetDesc1() else {
                    continue;
                };
                if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
                    continue;
                }
                let end = desc
                    .Description
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(desc.Description.len());
                let name = String::from_utf16_lossy(&desc.Description[..end]);
                let vendor = match desc.VendorId {
                    0x10DE => "NVIDIA",
                    0x1002 | 0x1022 => "AMD",
                    0x8086 => "Intel",
                    _ => "GPU",
                }
                .to_string();
                let dedicated_bytes = desc.DedicatedVideoMemory as u64;
                let shared_bytes = desc.SharedSystemMemory as u64;
                let is_integrated = dedicated_bytes <= INTEGRATED_DEDICATED_THRESHOLD;
                let segment = if is_integrated {
                    DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL
                } else {
                    DXGI_MEMORY_SEGMENT_GROUP_LOCAL
                };
                let used = adapter
                    .cast::<IDXGIAdapter3>()
                    .ok()
                    .and_then(|a3| {
                        let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                        a3.QueryVideoMemoryInfo(0, segment, &mut info).ok()?;
                        Some(info.CurrentUsage)
                    })
                    .unwrap_or(0);
                let total = if is_integrated && shared_bytes > 0 {
                    shared_bytes
                } else {
                    dedicated_bytes
                };

                gpus.push(DxgiGpuInfo {
                    name,
                    vendor,
                    vendor_id: desc.VendorId,
                    luid_high: desc.AdapterLuid.HighPart,
                    luid_low: desc.AdapterLuid.LowPart,
                    vram_used_bytes: used,
                    vram_total_bytes: total,
                    dedicated_bytes,
                });
            }
        }
        // Sort integrated (smaller dedicated VRAM) first as GPU 0, discrete as GPU 1.
        gpus.sort_by_key(|g| g.dedicated_bytes);
        gpus.truncate(2);
        gpus
    }

    // ---- 8. PDH Counters (always English counter paths for locale safety!) ----
    pub struct PdhCounters {
        query: PDH_HQUERY,
        cpu_perf: Option<PDH_HCOUNTER>,
        disk_pct: Option<PDH_HCOUNTER>,
        disk_read: Option<PDH_HCOUNTER>,
        disk_write: Option<PDH_HCOUNTER>,
        net_recv: Option<PDH_HCOUNTER>,
        net_send: Option<PDH_HCOUNTER>,
        gpu_engine: Option<PDH_HCOUNTER>,
        net_buf: Vec<u8>,
        gpu_buf: Vec<u8>,
    }

    impl PdhCounters {
        pub fn new() -> Option<Self> {
            unsafe {
                let mut query = PDH_HQUERY::default();
                if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != 0 {
                    return None;
                }
                let add = |path: PCWSTR| -> Option<PDH_HCOUNTER> {
                    let mut c = PDH_HCOUNTER::default();
                    if PdhAddEnglishCounterW(query, path, 0, &mut c) == 0 {
                        Some(c)
                    } else {
                        None
                    }
                };
                let c = Self {
                    query,
                    cpu_perf: add(w!(r"\Processor Information(_Total)\% Processor Performance")),
                    disk_pct: add(w!(r"\PhysicalDisk(_Total)\% Disk Time")),
                    disk_read: add(w!(r"\PhysicalDisk(_Total)\Disk Read Bytes/sec")),
                    disk_write: add(w!(r"\PhysicalDisk(_Total)\Disk Write Bytes/sec")),
                    net_recv: add(w!(r"\Network Interface(*)\Bytes Received/sec")),
                    net_send: add(w!(r"\Network Interface(*)\Bytes Sent/sec")),
                    gpu_engine: add(w!(r"\GPU Engine(*)\Utilization Percentage")),
                    net_buf: Vec::with_capacity(8192),
                    gpu_buf: Vec::with_capacity(32768),
                };
                let _ = PdhCollectQueryData(query);
                Some(c)
            }
        }

        fn read_scalar(counter: Option<PDH_HCOUNTER>) -> f64 {
            let Some(counter) = counter else {
                return 0.0;
            };
            unsafe {
                let mut val = PDH_FMT_COUNTERVALUE::default();
                if PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, None, &mut val) == 0 {
                    val.Anonymous.doubleValue.max(0.0)
                } else {
                    0.0
                }
            }
        }

        fn read_array_sum(counter: Option<PDH_HCOUNTER>, buf: &mut Vec<u8>) -> f64 {
            let Some(counter) = counter else {
                return 0.0;
            };
            unsafe {
                let mut buf_size = 0u32;
                let mut item_count = 0u32;
                let _ = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    None,
                );
                if buf_size == 0 || item_count == 0 {
                    return 0.0;
                }
                if buf.len() < buf_size as usize {
                    buf.resize(buf_size as usize, 0);
                }
                if PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    Some(buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W),
                ) != 0
                {
                    return 0.0;
                }
                let items = std::slice::from_raw_parts(
                    buf.as_ptr() as *const PDH_FMT_COUNTERVALUE_ITEM_W,
                    item_count as usize,
                );
                items
                    .iter()
                    .map(|it| it.FmtValue.Anonymous.doubleValue.max(0.0))
                    .filter(|v| v.is_finite())
                    .sum()
            }
        }

        fn read_gpu_engine_by_pid(
            counter: Option<PDH_HCOUNTER>,
            buf: &mut Vec<u8>,
        ) -> (
            std::collections::HashMap<(i32, u32), f32>,
            std::collections::HashMap<u32, f32>,
        ) {
            let mut per_luid_eng: std::collections::HashMap<((i32, u32), String), f32> =
                std::collections::HashMap::new();
            let mut per_pid_luid_eng: std::collections::HashMap<(u32, (i32, u32), String), f32> =
                std::collections::HashMap::new();
            let Some(counter) = counter else {
                return (std::collections::HashMap::new(), std::collections::HashMap::new());
            };
            unsafe {
                let mut buf_size = 0u32;
                let mut item_count = 0u32;
                let _ = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    None,
                );
                if buf_size == 0 || item_count == 0 {
                    return (std::collections::HashMap::new(), std::collections::HashMap::new());
                }
                if buf.len() < buf_size as usize {
                    buf.resize(buf_size as usize, 0);
                }
                if PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    Some(buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W),
                ) != 0
                {
                    return (std::collections::HashMap::new(), std::collections::HashMap::new());
                }
                let items = std::slice::from_raw_parts(
                    buf.as_ptr() as *const PDH_FMT_COUNTERVALUE_ITEM_W,
                    item_count as usize,
                );
                for it in items {
                    let val = it.FmtValue.Anonymous.doubleValue.max(0.0);
                    if !val.is_finite() || val <= 0.01 || it.szName.is_null() {
                        continue;
                    }
                    if let Ok(name) = it.szName.to_string() {
                        if let Some((pid, luid, engtype)) = parse_gpu_engine_instance(&name) {
                            let v = val as f32;
                            let eng_key = (luid, engtype.to_string());
                            let luid_entry = per_luid_eng.entry(eng_key.clone()).or_insert(0.0);
                            *luid_entry = (*luid_entry + v).min(100.0);

                            let pid_key = (pid, luid, eng_key.1);
                            let pid_entry = per_pid_luid_eng.entry(pid_key).or_insert(0.0);
                            *pid_entry = (*pid_entry + v).min(100.0);
                        }
                    }
                }
            }

            // Per-LUID utilization is the max across engine types (matches Windows Task Manager).
            let mut by_luid: std::collections::HashMap<(i32, u32), f32> =
                std::collections::HashMap::new();
            for ((luid, _), pct) in per_luid_eng {
                let entry = by_luid.entry(luid).or_insert(0.0);
                if pct > *entry {
                    *entry = pct;
                }
            }

            let mut by_pid: std::collections::HashMap<u32, f32> = std::collections::HashMap::new();
            for ((pid, _, _), pct) in per_pid_luid_eng {
                let entry = by_pid.entry(pid).or_insert(0.0);
                if pct > *entry {
                    *entry = pct;
                }
            }

            (by_luid, by_pid)
        }

        pub fn collect(
            &mut self,
        ) -> (
            f32,
            f32,
            u64,
            u64,
            u64,
            u64,
            std::collections::HashMap<(i32, u32), f32>,
            std::collections::HashMap<u32, f32>,
        ) {
            unsafe {
                let _ = PdhCollectQueryData(self.query);
            }
            let cpu_perf_pct = Self::read_scalar(self.cpu_perf) as f32;
            let disk_pct = (Self::read_scalar(self.disk_pct) as f32).clamp(0.0, 100.0);
            let disk_read = Self::read_scalar(self.disk_read) as u64;
            let disk_write = Self::read_scalar(self.disk_write) as u64;
            let net_recv = Self::read_array_sum(self.net_recv, &mut self.net_buf) as u64;
            let net_send = Self::read_array_sum(self.net_send, &mut self.net_buf) as u64;
            let (gpu_by_luid, gpu_by_pid) =
                Self::read_gpu_engine_by_pid(self.gpu_engine, &mut self.gpu_buf);
            (
                cpu_perf_pct,
                disk_pct,
                disk_read,
                disk_write,
                net_recv,
                net_send,
                gpu_by_luid,
                gpu_by_pid,
            )
        }
    }

    impl Drop for PdhCounters {
        fn drop(&mut self) {
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
        }
    }
}

pub struct SensorCollector {
    nvml: Option<nvml_wrapper::Nvml>,
    #[cfg(windows)]
    dxgi_factory: Option<windows::Win32::Graphics::Dxgi::IDXGIFactory1>,
    #[cfg(windows)]
    pdh: Option<win_sensors::PdhCounters>,
    #[cfg(windows)]
    pawnio: win_sensors::PawnIoIntelReader,
    #[cfg(windows)]
    wmi: win_sensors::WmiThermalFallback,
    pawnio_detected: bool,
    cpu_base_ghz: Option<f32>,
    cpu_brand: String,
    cpu_cores_logical: usize,
    cpu_cores_physical: usize,
    mem_speed_mts: Option<u32>,
    net_adapter_name: String,
    net_ip_v4: String,
    tick_divider: u32,
    cached_drives: Vec<DriveTemp>,
    pub last_gpu_by_pid: std::collections::HashMap<u32, f32>,
    cpu_hist: RingHistory,
    mem_hist: RingHistory,
    gpu0_hist: RingHistory,
    gpu1_hist: RingHistory,
    disk_hist: RingHistory,
    net_mbps_hist: VecDeque<f32>,
}

impl SensorCollector {
    pub fn new(sys: &mut sysinfo::System) -> Self {
        sys.refresh_cpu_all();
        let cpu_brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_else(|| "Unknown CPU".into());
        let cpu_cores_logical = sys.cpus().len().max(1);
        let cpu_cores_physical = sysinfo::System::physical_core_count().unwrap_or(cpu_cores_logical);

        // NVML dynamically loads nvml.dll via libloading — never crashes on AMD/Intel systems.
        let nvml = nvml_wrapper::Nvml::init().ok();

        #[cfg(windows)]
        let (dxgi_factory, pdh, pawnio, wmi, pawnio_detected, cpu_base_ghz, mem_speed_mts, net_info, cached_drives) = {
            let dxgi_factory = win_sensors::create_dxgi_factory();
            let pdh = win_sensors::PdhCounters::new();
            let pawnio = win_sensors::PawnIoIntelReader::new();
            let wmi = win_sensors::WmiThermalFallback::new();
            let pawnio_det = pawnio.is_active() || win_sensors::detect_pawnio();
            let (_, base) = win_sensors::read_cpu_power_mhz(cpu_cores_logical);
            let speed = win_sensors::read_memory_speed_mts();
            let net = win_sensors::read_primary_network_info();
            let drives = win_sensors::read_drive_temperatures();
            (dxgi_factory, pdh, pawnio, wmi, pawnio_det, base, speed, net, drives)
        };
        #[cfg(not(windows))]
        let (pawnio_detected, cpu_base_ghz, mem_speed_mts, net_info, cached_drives) =
            (false, None, None, ("Network".into(), "—".into()), Vec::new());

        Self {
            nvml,
            #[cfg(windows)]
            dxgi_factory,
            #[cfg(windows)]
            pdh,
            #[cfg(windows)]
            pawnio,
            #[cfg(windows)]
            wmi,
            pawnio_detected,
            cpu_base_ghz,
            cpu_brand,
            cpu_cores_logical,
            cpu_cores_physical,
            mem_speed_mts,
            net_adapter_name: net_info.0,
            net_ip_v4: net_info.1,
            tick_divider: 0,
            cached_drives,
            last_gpu_by_pid: std::collections::HashMap::new(),
            cpu_hist: RingHistory::new(),
            mem_hist: RingHistory::new(),
            gpu0_hist: RingHistory::new(),
            gpu1_hist: RingHistory::new(),
            disk_hist: RingHistory::new(),
            net_mbps_hist: VecDeque::from(vec![0.0; HISTORY_LEN]),
        }
    }

    pub fn collect(&mut self, sys: &mut sysinfo::System, full_perf: bool) -> PerfSnapshot {
        sys.refresh_cpu_usage();
        let cpu_util = sys.global_cpu_usage().clamp(0.0, 100.0);
        let cpu_per_core: Vec<f32> = if full_perf {
            sys.cpus()
                .iter()
                .map(|c| c.usage().clamp(0.0, 100.0))
                .collect()
        } else {
            Vec::new()
        };
        let uptime_secs = sysinfo::System::uptime().unwrap_or(0);
        #[cfg(windows)]
        let (process_count, threads_count, handles_count) = win_sensors::read_perf_counts();
        #[cfg(not(windows))]
        let (process_count, threads_count, handles_count) = (sys.processes().len(), 0, 0);

        #[cfg(windows)]
        let (mem_used, mem_total, mem_avail, commit_used, commit_total, mem_pct) =
            win_sensors::read_memory();
        #[cfg(not(windows))]
        let (mem_used, mem_total, mem_avail, commit_used, commit_total, mem_pct) =
            (0, 0, 0, 0, 0, 0.0);

        #[cfg(windows)]
        let (cpu_perf_pct, disk_pct, disk_read, disk_write, net_recv, net_send, gpu_by_luid, gpu_by_pid) =
            self.pdh
                .as_mut()
                .map(|p| p.collect())
                .unwrap_or_else(|| {
                    (
                        0.0,
                        0.0,
                        0,
                        0,
                        0,
                        0,
                        std::collections::HashMap::new(),
                        std::collections::HashMap::new(),
                    )
                });
        #[cfg(not(windows))]
        let (cpu_perf_pct, disk_pct, disk_read, disk_write, net_recv, net_send, _gpu_by_luid, gpu_by_pid) = (
            0.0f32,
            0.0f32,
            0u64,
            0u64,
            0u64,
            0u64,
            std::collections::HashMap::<(i32, u32), f32>::new(),
            std::collections::HashMap::new(),
        );
        self.last_gpu_by_pid = gpu_by_pid;

        // Modular CPU sensor chain:
        // 1. PawnIO IntelMSR (read-only package temp & RAPL power; zero bundled drivers)
        // 2. HWiNFO Shared Memory (Global\HWiNFO_SENS_SM2)
        // 3. Lazy read-only WMI thermal zone fallback
        let mut hwinfo_active = false;
        #[cfg(windows)]
        let (aux, cpu_sensor_status) = {
            let from_pawn = self.pawnio.try_read();
            if let Some(p) = from_pawn {
                (p, "Sensors: PawnIO (IntelMSR)".to_string())
            } else if let Some(h) = win_sensors::try_read_hwinfo() {
                hwinfo_active = true;
                (h, "Sensors: HWiNFO SM2".to_string())
            } else if let Some(t) = self.wmi.read_temp_c() {
                (
                    CpuAuxReading {
                        temp_c: Some(t),
                        source: "ACPI",
                        ..Default::default()
                    },
                    "Sensors: WMI (ACPI)".to_string(),
                )
            } else {
                (
                    CpuAuxReading::default(),
                    self.pawnio.state().status_detail().to_string(),
                )
            }
        };
        #[cfg(not(windows))]
        let (aux, cpu_sensor_status) = (CpuAuxReading::default(), "Sensors: Unavailable".to_string());

        // Effective CPU clock: prefer HWiNFO -> PDH % Processor Performance * Base -> Win32 MHz.
        let cpu_clock_ghz = aux
            .clock_mhz
            .map(|mhz| mhz / 1000.0)
            .or_else(|| {
                if cpu_perf_pct > 10.0 {
                    self.cpu_base_ghz.map(|base| base * (cpu_perf_pct / 100.0))
                } else {
                    None
                }
            })
            .or_else(|| {
                #[cfg(windows)]
                {
                    win_sensors::read_cpu_power_mhz(self.cpu_cores_logical).0
                }
                #[cfg(not(windows))]
                {
                    None
                }
            });

        // Refresh NVMe/SSD temps and active network IP every ~5 seconds when viewing Performance.
        self.tick_divider = self.tick_divider.wrapping_add(1);
        #[cfg(windows)]
        if full_perf && self.tick_divider % 5 == 0 {
            self.cached_drives = win_sensors::read_drive_temperatures();
            let net = win_sensors::read_primary_network_info();
            self.net_adapter_name = net.0;
            self.net_ip_v4 = net.1;
        }
        let mut drive_temps = self.cached_drives.clone();
        if drive_temps.is_empty() {
            if let Some(ssd_t) = aux.ssd_temp_c {
                drive_temps.push(DriveTemp {
                    name: "SSD (HWiNFO)".into(),
                    temp_c: ssd_t.round() as i32,
                });
            }
        }

        // Dual-GPU clean separation: GPU 0 (integrated / primary), GPU 1 (discrete when present).
        // Only enrich NVIDIA (vendor_id == 0x10DE) with NVML & HWiNFO hotspot/fan RPM — never mix metrics.
        let enrich_nvidia = |gpu: &mut GpuSnapshot| {
            if let Some(nvml) = &self.nvml {
                if let Ok(dev) = nvml.device_by_index(0) {
                    gpu.nvml_active = true;
                    if let Ok(name) = dev.name() {
                        gpu.name = name;
                    }
                    gpu.vendor = "NVIDIA".into();
                    if let Ok(util) = dev.utilization_rates() {
                        gpu.util_pct = util.gpu as f32;
                    }
                    if let Ok(mem) = dev.memory_info() {
                        gpu.vram_used_bytes = mem.used;
                        gpu.vram_total_bytes = mem.total;
                    }
                    if let Ok(temp) = dev.temperature(
                        nvml_wrapper::enum_wrappers::device::TemperatureSensor::Gpu,
                    ) {
                        gpu.temp_c = Some(temp as f32);
                    }
                    if let Ok(core_clk) =
                        dev.clock_info(nvml_wrapper::enum_wrappers::device::Clock::Graphics)
                    {
                        gpu.core_clock_mhz = Some(core_clk);
                    }
                    if let Ok(mem_clk) =
                        dev.clock_info(nvml_wrapper::enum_wrappers::device::Clock::Memory)
                    {
                        gpu.mem_clock_mhz = Some(mem_clk);
                    }
                    if let Ok(mw) = dev.power_usage() {
                        gpu.power_watts = Some(mw as f32 / 1000.0);
                    }
                    if let Ok(fan) = dev.fan_speed(0) {
                        gpu.fan_pct = Some(fan);
                    }
                }
            }
            gpu.hotspot_temp_c = aux.gpu_hotspot_c;
            gpu.fan_rpm = aux.gpu_fan_rpm;
        };

        #[cfg(windows)]
        let (gpu0, gpu1) = {
            let adapters = self
                .dxgi_factory
                .as_ref()
                .map(win_sensors::read_dxgi_gpus)
                .unwrap_or_default();
            let to_snapshot = |info: &win_sensors::DxgiGpuInfo| -> GpuSnapshot {
                let util = gpu_by_luid
                    .get(&(info.luid_high, info.luid_low))
                    .copied()
                    .unwrap_or(0.0);
                let mut snap = GpuSnapshot {
                    name: info.name.clone(),
                    vendor: info.vendor.clone(),
                    util_pct: util,
                    vram_used_bytes: info.vram_used_bytes,
                    vram_total_bytes: info.vram_total_bytes,
                    ..Default::default()
                };
                if info.vendor_id == 0x10DE {
                    enrich_nvidia(&mut snap);
                }
                snap
            };
            if adapters.is_empty() {
                let mut fallback = GpuSnapshot::default();
                if self.nvml.is_some() {
                    enrich_nvidia(&mut fallback);
                }
                (fallback, None)
            } else {
                let g0 = to_snapshot(&adapters[0]);
                let g1 = adapters.get(1).map(to_snapshot);
                (g0, g1)
            }
        };
        #[cfg(not(windows))]
        let (gpu0, gpu1) = {
            let mut g0 = GpuSnapshot::default();
            if self.nvml.is_some() {
                enrich_nvidia(&mut g0);
            }
            (g0, None)
        };

        // Dynamic network graph ceiling based on the 60-second window peak.
        let net_total_mbps = ((net_recv.saturating_add(net_send)) as f32 * 8.0) / 1_000_000.0;
        if self.net_mbps_hist.len() >= HISTORY_LEN {
            self.net_mbps_hist.pop_front();
        }
        self.net_mbps_hist.push_back(net_total_mbps.max(0.0));
        let net_raw_mbps_samples: Vec<f32> = self.net_mbps_hist.iter().copied().collect();
        let peak_mbps = net_raw_mbps_samples
            .iter()
            .copied()
            .fold(0.0f32, f32::max);
        let scale_mbps = choose_net_scale_mbps(peak_mbps);
        let net_samples: Vec<f32> = net_raw_mbps_samples
            .iter()
            .map(|&v| ((v / scale_mbps) * 100.0).clamp(0.0, 100.0))
            .collect();
        let net_max_label = format_net_scale_label(scale_mbps);

        self.cpu_hist.push(cpu_util);
        self.mem_hist.push(mem_pct);
        self.gpu0_hist.push(gpu0.util_pct);
        self.gpu1_hist
            .push(gpu1.as_ref().map(|g| g.util_pct).unwrap_or(0.0));
        self.disk_hist.push(disk_pct);

        PerfSnapshot {
            cpu_brand: self.cpu_brand.clone(),
            cpu_util_pct: cpu_util,
            cpu_clock_ghz,
            cpu_base_ghz: self.cpu_base_ghz,
            cpu_temp_c: aux.temp_c,
            cpu_power_w: aux.power_w,
            cpu_temp_source: if aux.source.is_empty() {
                "—".into()
            } else {
                aux.source.into()
            },
            cpu_sensor_status,
            cpu_cores_logical: self.cpu_cores_logical,
            cpu_cores_physical: self.cpu_cores_physical,
            process_count,
            threads_count,
            handles_count,
            uptime_secs,
            cpu_samples: self.cpu_hist.samples(),
            cpu_per_core,

            mem_used_bytes: mem_used,
            mem_total_bytes: mem_total,
            mem_avail_bytes: mem_avail,
            mem_commit_used_bytes: commit_used,
            mem_commit_total_bytes: commit_total,
            mem_speed_mts: self.mem_speed_mts,
            mem_util_pct: mem_pct,
            mem_samples: self.mem_hist.samples(),

            gpu0,
            gpu0_samples: self.gpu0_hist.samples(),
            gpu1,
            gpu1_samples: self.gpu1_hist.samples(),

            disk_active_pct: disk_pct,
            disk_read_bps: disk_read,
            disk_write_bps: disk_write,
            drive_temps,
            disk_samples: self.disk_hist.samples(),

            net_adapter_name: self.net_adapter_name.clone(),
            net_ip_v4: self.net_ip_v4.clone(),
            net_recv_bps: net_recv,
            net_send_bps: net_send,
            net_samples,
            net_raw_mbps_samples,
            net_max_label,

            pawnio_detected: self.pawnio_detected,
            hwinfo_active,
        }
    }
}

/// Picks a clean Task-Manager-style ceiling in Mbps for the 60-second network chart.
pub fn choose_net_scale_mbps(peak_mbps: f32) -> f32 {
    const STEPS: [f32; 12] = [
        1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0,
    ];
    let target = (peak_mbps * 1.1).max(0.0);
    for &step in &STEPS {
        if target <= step {
            return step;
        }
    }
    (target / 1000.0).ceil() * 1000.0
}

pub fn format_net_scale_label(scale_mbps: f32) -> String {
    if scale_mbps >= 1000.0 {
        let gbps = scale_mbps / 1000.0;
        if (gbps - gbps.round()).abs() < 0.05 {
            format!("{:.0} Gbps", gbps)
        } else {
            format!("{:.1} Gbps", gbps)
        }
    } else {
        format!("{:.0} Mbps", scale_mbps)
    }
}

/// Returns `0` (normal), `1` (warm/warning), or `2` (hot/critical) for temperature coloring.
pub fn temp_severity(temp_c: Option<f32>, warn_c: f32, hot_c: f32) -> i32 {
    match temp_c {
        Some(t) if t >= hot_c => 2,
        Some(t) if t >= warn_c => 1,
        _ => 0,
    }
}

/// Parses SMBIOS Type 17 records to find the highest configured DDR/LPDDR speed (MT/s),
/// skipping unpopulated DIMM slots (`Size == 0`) and honoring SMBIOS 3.2+ `0xFFFF` extended speed fields.
pub fn parse_smbios_memory_speed(data: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    let mut best_speed = 0u32;
    while pos + 4 <= data.len() {
        let s_type = data[pos];
        let s_len = data[pos + 1] as usize;
        if s_len < 4 || pos + s_len > data.len() {
            break;
        }
        if s_type == 17 && s_len >= 0x17 {
            let size_word = u16::from_le_bytes([data[pos + 0x0C], data[pos + 0x0D]]);
            if size_word != 0 {
                let raw_cfg = if s_len >= 0x22 {
                    u16::from_le_bytes([data[pos + 0x20], data[pos + 0x21]]) as u32
                } else {
                    0
                };
                let raw_max = u16::from_le_bytes([data[pos + 0x15], data[pos + 0x16]]) as u32;

                let cfg_speed = if raw_cfg == 0xFFFF && s_len >= 0x5C {
                    u32::from_le_bytes([
                        data[pos + 0x58],
                        data[pos + 0x59],
                        data[pos + 0x5A],
                        data[pos + 0x5B],
                    ])
                } else {
                    raw_cfg
                };
                let max_speed = if raw_max == 0xFFFF && s_len >= 0x58 {
                    u32::from_le_bytes([
                        data[pos + 0x54],
                        data[pos + 0x55],
                        data[pos + 0x56],
                        data[pos + 0x57],
                    ])
                } else {
                    raw_max
                };

                let speed = if (400..=20_000).contains(&cfg_speed) {
                    cfg_speed
                } else if (400..=20_000).contains(&max_speed) {
                    max_speed
                } else {
                    0
                };
                if speed > best_speed {
                    best_speed = speed;
                }
            }
        }
        let mut end = pos + s_len;
        while end + 1 < data.len() {
            if data[end] == 0 && data[end + 1] == 0 {
                end += 2;
                break;
            }
            end += 1;
        }
        pos = end;
    }
    if best_speed > 0 {
        Some(best_speed)
    } else {
        None
    }
}

/// Parses a Windows PDH `\GPU Engine(...)` instance string into `(pid, (luid_high, luid_low), engtype)`.
pub fn parse_gpu_engine_instance(instance: &str) -> Option<(u32, (i32, u32), &str)> {
    let pid_idx = instance.find("pid_")?;
    let pid_rest = &instance[pid_idx + 4..];
    let pid_end = pid_rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(pid_rest.len());
    if pid_end == 0 {
        return None;
    }
    let pid = pid_rest[..pid_end].parse::<u32>().ok()?;

    let luid_idx = instance.find("luid_0x")?;
    let luid_rest = &instance[luid_idx + 7..];
    let (high_hex, after_high) = luid_rest.split_once("_0x")?;
    let low_end = after_high
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(after_high.len());
    if high_hex.is_empty() || low_end == 0 {
        return None;
    }
    let luid_high = u32::from_str_radix(high_hex, 16).ok()? as i32;
    let luid_low = u32::from_str_radix(&after_high[..low_end], 16).ok()?;

    let eng_idx = instance.find("engtype_")?;
    let eng_rest = &instance[eng_idx + 8..];
    let eng_end = eng_rest
        .find(|c: char| c == ' ' || c == ')')
        .unwrap_or(eng_rest.len());
    let engtype = if eng_end == 0 {
        "3D"
    } else {
        &eng_rest[..eng_end]
    };

    Some((pid, (luid_high, luid_low), engtype))
}

#[cfg(test)]
pub fn parse_pid_from_gpu_instance(instance: &str) -> Option<u32> {
    parse_gpu_engine_instance(instance).map(|(pid, _, _)| pid)
}

pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let s = secs % 60;
    if days > 0 {
        format!("{days}:{hours:02}:{mins:02}:{s:02}")
    } else {
        format!("{hours}:{mins:02}:{s:02}")
    }
}

pub fn format_mbps(bytes_per_sec: u64) -> String {
    let mbps = (bytes_per_sec as f64 * 8.0) / 1_000_000.0;
    if mbps >= 100.0 {
        format!("{mbps:.0} Mbps")
    } else if mbps >= 1.0 {
        format!("{mbps:.1} Mbps")
    } else {
        let kbps = (bytes_per_sec as f64 * 8.0) / 1_000.0;
        format!("{kbps:.0} Kbps")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_history_caps_and_builds_svg_paths() {
        let mut rh = RingHistory::new();
        for i in 0..80 {
            rh.push((i % 100) as f32);
        }
        assert_eq!(rh.as_slice_vec().len(), HISTORY_LEN);
        let (line, fill) = build_svg_paths(&rh.samples(), 800.0, 240.0);
        assert!(line.starts_with("M 0.0 "));
        assert!(line.contains(" L 800.0 "));
        assert!(fill.ends_with("L 800.0 240.0 L 0.0 240.0 Z"));
    }

    #[test]
    fn formats_uptime_and_mbps() {
        assert_eq!(format_uptime(3661), "1:01:01");
        assert_eq!(format_uptime(90061), "1:01:01:01");
        assert_eq!(format_mbps(12_500_000), "100 Mbps");
    }

    #[test]
    fn parses_pid_from_pdh_gpu_engine_instance() {
        assert_eq!(
            parse_pid_from_gpu_instance("pid_1234_luid_0x00000000_0x000102a1_phys_0_eng_0_engtype_3D"),
            Some(1234)
        );
        assert_eq!(
            parse_gpu_engine_instance(
                "pid_4321_luid_0x00000000_0x000102a1_phys_0_eng_2_engtype_VideoDecode"
            ),
            Some((4321, (0, 0x102a1), "VideoDecode"))
        );
        assert_eq!(parse_gpu_engine_instance("no_pid_here"), None);
    }

    #[test]
    fn parses_smbios_type17_skipping_empty_slots_and_handling_extended_speed() {
        let mut raw = Vec::new();
        // Record 1: unpopulated DIMM (size = 0) with bogus speed 5600
        let mut empty = vec![0u8; 0x22];
        empty[0] = 17;
        empty[1] = 0x22;
        empty[0x15..0x17].copy_from_slice(&5600u16.to_le_bytes());
        empty[0x20..0x22].copy_from_slice(&5600u16.to_le_bytes());
        raw.extend_from_slice(&empty);
        raw.extend_from_slice(&[0, 0]);

        // Record 2: populated DIMM (size = 16384 MB) with configured 4800 MT/s
        let mut dimm1 = vec![0u8; 0x22];
        dimm1[0] = 17;
        dimm1[1] = 0x22;
        dimm1[0x0C..0x0E].copy_from_slice(&16384u16.to_le_bytes());
        dimm1[0x20..0x22].copy_from_slice(&4800u16.to_le_bytes());
        raw.extend_from_slice(&dimm1);
        raw.extend_from_slice(&[0, 0]);

        assert_eq!(parse_smbios_memory_speed(&raw), Some(4800));

        // Record 3: extended speed (>65535 sentinel 0xFFFF -> read at 0x58)
        let mut ext = vec![0u8; 0x5C];
        ext[0] = 17;
        ext[1] = 0x5C;
        ext[0x0C..0x0E].copy_from_slice(&8192u16.to_le_bytes());
        ext[0x20..0x22].copy_from_slice(&0xFFFFu16.to_le_bytes());
        ext[0x58..0x5C].copy_from_slice(&6400u32.to_le_bytes());
        raw.extend_from_slice(&ext);
        raw.extend_from_slice(&[0, 0]);

        assert_eq!(parse_smbios_memory_speed(&raw), Some(6400));
    }

    #[test]
    fn chooses_clean_dynamic_network_scales_and_temp_severity() {
        assert_eq!(choose_net_scale_mbps(0.0), 1.0);
        assert_eq!(choose_net_scale_mbps(8.0), 10.0);
        assert_eq!(choose_net_scale_mbps(95.0), 250.0);
        assert_eq!(choose_net_scale_mbps(850.0), 1000.0);
        assert_eq!(format_net_scale_label(10.0), "10 Mbps");
        assert_eq!(format_net_scale_label(1000.0), "1 Gbps");
        assert_eq!(format_net_scale_label(2500.0), "2.5 Gbps");

        assert_eq!(temp_severity(None, 75.0, 88.0), 0);
        assert_eq!(temp_severity(Some(60.0), 75.0, 88.0), 0);
        assert_eq!(temp_severity(Some(78.0), 75.0, 88.0), 1);
        assert_eq!(temp_severity(Some(91.0), 75.0, 88.0), 2);
    }
}
