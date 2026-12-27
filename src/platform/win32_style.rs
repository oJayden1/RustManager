use crate::config::{Config, ThemeMode, ThemePreset};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub fn to_slint(self) -> slint::Color {
        slint::Color::from_rgb_u8(self.r, self.g, self.b)
    }

    pub fn with_alpha(self, alpha: u8) -> slint::Color {
        slint::Color::from_argb_u8(alpha, self.r, self.g, self.b)
    }

    pub fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn relative_luminance(self) -> f32 {
        let ch = |v: u8| {
            let s = v as f32 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(self.r) + 0.7152 * ch(self.g) + 0.0722 * ch(self.b)
    }

    /// Readable foreground text color (dark ink on bright Fluent accents, white on deep accents).
    pub fn contrasting_on_accent(self) -> Self {
        if self.relative_luminance() > 0.36 {
            RgbColor::new(17, 17, 17)
        } else {
            RgbColor::new(255, 255, 255)
        }
    }

    pub fn lighten(self, amount: f32) -> Self {
        Self {
            r: (self.r as f32 + (255.0 - self.r as f32) * amount)
                .clamp(0.0, 255.0)
                .round() as u8,
            g: (self.g as f32 + (255.0 - self.g as f32) * amount)
                .clamp(0.0, 255.0)
                .round() as u8,
            b: (self.b as f32 + (255.0 - self.b as f32) * amount)
                .clamp(0.0, 255.0)
                .round() as u8,
        }
    }

    pub fn darken(self, amount: f32) -> Self {
        Self {
            r: (self.r as f32 * (1.0 - amount)).clamp(0.0, 255.0).round() as u8,
            g: (self.g as f32 * (1.0 - amount)).clamp(0.0, 255.0).round() as u8,
            b: (self.b as f32 * (1.0 - amount)).clamp(0.0, 255.0).round() as u8,
        }
    }

    pub fn from_hsl(h: f32, s_pct: f32, l_pct: f32) -> Self {
        let h = h.rem_euclid(360.0);
        let s = (s_pct / 100.0).clamp(0.0, 1.0);
        let l = (l_pct / 100.0).clamp(0.0, 1.0);

        let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
        let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
        let m = l - c / 2.0;

        let (r1, g1, b1) = match h {
            h if h < 60.0 => (c, x, 0.0),
            h if h < 120.0 => (x, c, 0.0),
            h if h < 180.0 => (0.0, c, x),
            h if h < 240.0 => (0.0, x, c),
            h if h < 300.0 => (x, 0.0, c),
            _ => (c, 0.0, x),
        };

        Self {
            r: ((r1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
            g: ((g1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
            b: ((b1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
        }
    }

    pub fn to_hsl(self) -> (f32, f32, f32) {
        let r = self.r as f32 / 255.0;
        let g = self.g as f32 / 255.0;
        let b = self.b as f32 / 255.0;
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let d = max - min;
        let l = (max + min) / 2.0;

        if d == 0.0 {
            return (0.0, 0.0, l * 100.0);
        }

        let s = if l > 0.5 {
            d / (2.0 - max - min)
        } else {
            d / (max + min)
        };

        let h = if (max - r).abs() < f32::EPSILON {
            ((g - b) / d + if g < b { 6.0 } else { 0.0 }) * 60.0
        } else if (max - g).abs() < f32::EPSILON {
            ((b - r) / d + 2.0) * 60.0
        } else {
            ((r - g) / d + 4.0) * 60.0
        };

        (h.rem_euclid(360.0), s * 100.0, l * 100.0)
    }
}

/// Windows 11's 8-color AccentPalette ramp (stored as 32 RGBA bytes in Registry).
/// Index 0 = AccentLight3, 1 = AccentLight2, 2 = AccentLight1, 3 = Accent,
/// 4 = AccentDark1, 5 = AccentDark2, 6 = AccentDark3, 7 = Darkest.
#[derive(Debug, Clone, Copy)]
pub struct AccentRamp {
    pub light3: RgbColor,
    pub light2: RgbColor,
    pub light1: RgbColor,
    pub base: RgbColor,
    pub dark1: RgbColor,
    pub dark2: RgbColor,
}

impl AccentRamp {
    pub fn from_palette_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 28 {
            return None;
        }
        let at = |i: usize| RgbColor::new(bytes[i * 4], bytes[i * 4 + 1], bytes[i * 4 + 2]);
        Some(Self {
            light3: at(0),
            light2: at(1),
            light1: at(2),
            base: at(3),
            dark1: at(4),
            dark2: at(5),
        })
    }

    pub fn from_single_color(color: RgbColor) -> Self {
        let (h, s, l) = color.to_hsl();
        let soft_s = s.min(75.0);
        Self {
            light3: RgbColor::from_hsl(h, soft_s, (l + 26.0).clamp(62.0, 88.0)),
            light2: RgbColor::from_hsl(h, soft_s, (l + 18.0).clamp(58.0, 78.0)),
            light1: RgbColor::from_hsl(h, soft_s, (l + 10.0).clamp(50.0, 70.0)),
            base: color,
            dark1: RgbColor::from_hsl(h, s.min(82.0), (l - 10.0).clamp(28.0, 48.0)),
            dark2: RgbColor::from_hsl(h, s.min(85.0), (l - 18.0).clamp(20.0, 38.0)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ResolvedPalette {
    pub is_dark: bool,
    pub use_amoled: bool,
    pub accent: RgbColor,
    pub accent_hover: RgbColor,
    pub accent_pressed: RgbColor,
    pub on_accent: RgbColor,
    pub windows_build: u32,
    pub mica_supported: bool,
}

impl Default for ResolvedPalette {
    fn default() -> Self {
        let accent = RgbColor::new(96, 205, 255); // Win11 Dark AccentLight2
        Self {
            is_dark: true,
            use_amoled: false,
            accent,
            accent_hover: RgbColor::new(153, 235, 255),
            accent_pressed: RgbColor::new(0, 152, 212),
            on_accent: accent.contrasting_on_accent(),
            windows_build: 0,
            mica_supported: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SystemStyle {
    pub is_dark: bool,
    pub accent_ramp: AccentRamp,
    pub windows_build: u32,
    pub mica_supported: bool,
}

impl Default for SystemStyle {
    fn default() -> Self {
        // Default Windows 11 blue Fluent ramp fallback
        Self {
            is_dark: true,
            accent_ramp: AccentRamp {
                light3: RgbColor::new(153, 235, 255),
                light2: RgbColor::new(96, 205, 255),
                light1: RgbColor::new(0, 159, 227),
                base: RgbColor::new(0, 120, 212),
                dark1: RgbColor::new(0, 95, 184),
                dark2: RgbColor::new(0, 74, 148),
            },
            windows_build: 0,
            mica_supported: false,
        }
    }
}

pub fn resolve_palette(cfg: &Config, system: SystemStyle) -> ResolvedPalette {
    let is_dark = system.is_dark;
    let use_amoled = cfg.theme_preset == ThemePreset::ObsidianAmoled && is_dark;

    let (accent, accent_hover, accent_pressed) = match cfg.theme_preset {
        ThemePreset::WindowsSystem => {
            let ramp = system.accent_ramp;
            if is_dark {
                // Match Windows 11 Task Manager & RustyFiles: AccentLight2 for dark mode!
                (ramp.light2, ramp.light3, ramp.light1)
            } else {
                // AccentDark1 for crisp contrast on light surfaces.
                (ramp.dark1, ramp.dark2, ramp.base)
            }
        }
        ThemePreset::TaskManager => {
            if is_dark {
                (
                    RgbColor::new(96, 205, 255),
                    RgbColor::new(140, 220, 255),
                    RgbColor::new(66, 178, 230),
                )
            } else {
                (
                    RgbColor::new(0, 103, 192),
                    RgbColor::new(0, 84, 160),
                    RgbColor::new(0, 120, 212),
                )
            }
        }
        ThemePreset::RustyFiles => {
            if is_dark {
                // Soft, calm lavender accent (low saturation)
                (
                    RgbColor::new(186, 168, 255),
                    RgbColor::new(208, 194, 255),
                    RgbColor::new(158, 138, 236),
                )
            } else {
                (
                    RgbColor::new(102, 76, 194),
                    RgbColor::new(84, 60, 166),
                    RgbColor::new(124, 98, 214),
                )
            }
        }
        ThemePreset::MidnightBlue => {
            if is_dark {
                (
                    RgbColor::new(122, 162, 247),
                    RgbColor::new(154, 186, 255),
                    RgbColor::new(94, 134, 222),
                )
            } else {
                (
                    RgbColor::new(45, 91, 184),
                    RgbColor::new(34, 72, 150),
                    RgbColor::new(64, 112, 206),
                )
            }
        }
        ThemePreset::Emerald => {
            if is_dark {
                (
                    RgbColor::new(88, 204, 156),
                    RgbColor::new(124, 220, 180),
                    RgbColor::new(60, 176, 128),
                )
            } else {
                (
                    RgbColor::new(16, 124, 82),
                    RgbColor::new(12, 100, 65),
                    RgbColor::new(24, 148, 100),
                )
            }
        }
        ThemePreset::Amber => {
            if is_dark {
                (
                    RgbColor::new(242, 190, 102),
                    RgbColor::new(252, 208, 134),
                    RgbColor::new(218, 164, 76),
                )
            } else {
                (
                    RgbColor::new(158, 100, 12),
                    RgbColor::new(130, 80, 6),
                    RgbColor::new(186, 120, 20),
                )
            }
        }
        ThemePreset::Rose => {
            if is_dark {
                (
                    RgbColor::new(240, 146, 168),
                    RgbColor::new(250, 176, 194),
                    RgbColor::new(216, 118, 142),
                )
            } else {
                (
                    RgbColor::new(178, 56, 92),
                    RgbColor::new(150, 42, 74),
                    RgbColor::new(204, 72, 110),
                )
            }
        }
        ThemePreset::ObsidianAmoled => {
            if is_dark {
                (
                    RgbColor::new(130, 188, 255),
                    RgbColor::new(164, 208, 255),
                    RgbColor::new(98, 160, 232),
                )
            } else {
                (
                    RgbColor::new(36, 92, 168),
                    RgbColor::new(26, 72, 138),
                    RgbColor::new(56, 116, 194),
                )
            }
        }
        ThemePreset::Custom => {
            let base = RgbColor::from_hsl(cfg.custom_hue, cfg.custom_sat, cfg.custom_light);
            if is_dark {
                (base, base.lighten(0.16), base.darken(0.14))
            } else {
                (base, base.darken(0.14), base.lighten(0.12))
            }
        }
    };

    ResolvedPalette {
        is_dark,
        use_amoled,
        accent,
        accent_hover,
        accent_pressed,
        on_accent: accent.contrasting_on_accent(),
        windows_build: system.windows_build,
        mica_supported: system.mica_supported,
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{
        DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMSBT_MAINWINDOW, DWMSBT_NONE,
        DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD,
    };
    use windows::Win32::UI::Controls::MARGINS;
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromRect, MONITORINFO, MONITOR_DEFAULTTONULL,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetSystemMetrics, GetWindowPlacement, IsIconic,
        IsZoomed, LoadImageW, SendMessageW, SetForegroundWindow, SetWindowPos, ShowWindow,
        HWND_NOTOPMOST, HWND_TOPMOST, ICON_BIG, ICON_SMALL, IMAGE_FLAGS, IMAGE_ICON, SM_CXICON,
        SM_CXSMICON, SM_CYICON, SM_CYSMICON, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_MAXIMIZE,
        SW_RESTORE, SW_SHOW, WINDOWPLACEMENT, WM_SETICON,
    };

    static CACHED_ICON_SMALL: AtomicIsize = AtomicIsize::new(0);
    static CACHED_ICON_BIG: AtomicIsize = AtomicIsize::new(0);

    #[repr(C)]
    struct OsVersionInfoW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
    }

    pub fn windows_build_number() -> u32 {
        unsafe {
            let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) else {
                return 0;
            };
            let Some(proc_addr) = GetProcAddress(ntdll, windows::core::s!("RtlGetVersion")) else {
                return 0;
            };
            let rtl_get_version: extern "system" fn(*mut OsVersionInfoW) -> i32 =
                std::mem::transmute(proc_addr);
            let mut info = OsVersionInfoW {
                dw_os_version_info_size: std::mem::size_of::<OsVersionInfoW>() as u32,
                dw_major_version: 0,
                dw_minor_version: 0,
                dw_build_number: 0,
                dw_platform_id: 0,
                sz_csd_version: [0; 128],
            };
            if rtl_get_version(&mut info) == 0 {
                info.dw_build_number
            } else {
                0
            }
        }
    }

    fn read_hkcu_dword(subkey: windows::core::PCWSTR, value: windows::core::PCWSTR) -> Option<u32> {
        unsafe {
            let mut data: u32 = 0;
            let mut size = std::mem::size_of::<u32>() as u32;
            let status = RegGetValueW(
                HKEY_CURRENT_USER,
                subkey,
                value,
                RRF_RT_REG_DWORD,
                None,
                Some(&mut data as *mut u32 as *mut c_void),
                Some(&mut size),
            );
            if status.is_ok() {
                Some(data)
            } else {
                None
            }
        }
    }

    fn read_accent_palette() -> Option<AccentRamp> {
        unsafe {
            let mut buf = [0u8; 64];
            let mut size = buf.len() as u32;
            let status = RegGetValueW(
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent"),
                w!("AccentPalette"),
                RRF_RT_REG_BINARY,
                None,
                Some(buf.as_mut_ptr() as *mut c_void),
                Some(&mut size),
            );
            if status.is_ok() {
                let len = (size as usize).min(buf.len());
                AccentRamp::from_palette_bytes(&buf[..len])
            } else {
                None
            }
        }
    }

    pub fn detect_system_style(mode: ThemeMode) -> SystemStyle {
        let build = windows_build_number();
        let is_dark = match mode {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => read_hkcu_dword(
                w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
                w!("AppsUseLightTheme"),
            )
            .map(|v| v == 0)
            .unwrap_or(true),
        };

        // Prefer Windows 11's actual 8-color AccentPalette ramp (matches Task Manager & RustyFiles).
        let accent_ramp = read_accent_palette()
            .or_else(|| {
                read_hkcu_dword(w!(r"Software\Microsoft\Windows\DWM"), w!("AccentColor")).map(
                    |abgr| {
                        AccentRamp::from_single_color(RgbColor::new(
                            (abgr & 0xFF) as u8,
                            ((abgr >> 8) & 0xFF) as u8,
                            ((abgr >> 16) & 0xFF) as u8,
                        ))
                    },
                )
            })
            .unwrap_or(SystemStyle::default().accent_ramp);

        SystemStyle {
            is_dark,
            accent_ramp,
            windows_build: build,
            mica_supported: build >= 22000,
        }
    }

    pub fn hwnd_from_slint(window: &slint::Window) -> Option<HWND> {
        let slint_handle = window.window_handle();
        let handle = slint_handle.window_handle().ok()?;
        match handle.as_raw() {
            RawWindowHandle::Win32(win32) => Some(HWND(win32.hwnd.get() as *mut c_void)),
            _ => None,
        }
    }

    pub fn apply_window_style(window: &slint::Window, palette: ResolvedPalette, use_mica: bool) {
        let Some(hwnd) = hwnd_from_slint(window) else {
            return;
        };

        unsafe {
            let dark: i32 = if palette.is_dark { 1 } else { 0 };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            );

            if palette.windows_build >= 22000 {
                let corner = DWMWCP_ROUND.0;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE,
                    &corner as *const i32 as *const c_void,
                    std::mem::size_of::<i32>() as u32,
                );

                let effective_mica = use_mica && !palette.use_amoled;
                let margins = if effective_mica {
                    MARGINS {
                        cxLeftWidth: -1,
                        cxRightWidth: -1,
                        cyTopHeight: -1,
                        cyBottomHeight: -1,
                    }
                } else {
                    MARGINS {
                        cxLeftWidth: 0,
                        cxRightWidth: 0,
                        cyTopHeight: 0,
                        cyBottomHeight: 0,
                    }
                };
                let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);

                let backdrop = if effective_mica {
                    DWMSBT_MAINWINDOW.0
                } else {
                    DWMSBT_NONE.0
                };
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_SYSTEMBACKDROP_TYPE,
                    &backdrop as *const i32 as *const c_void,
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }

    pub fn apply_window_icon(window: &slint::Window) {
        let Some(hwnd) = hwnd_from_slint(window) else {
            return;
        };
        unsafe {
            let Ok(hmod) = GetModuleHandleW(None) else {
                return;
            };
            let hinst: HINSTANCE = hmod.into();

            let mut small = CACHED_ICON_SMALL.load(Ordering::Relaxed);
            if small == 0 {
                let cx = GetSystemMetrics(SM_CXSMICON).max(16);
                let cy = GetSystemMetrics(SM_CYSMICON).max(16);
                if let Ok(h) = LoadImageW(
                    Some(hinst),
                    PCWSTR(1usize as *const u16),
                    IMAGE_ICON,
                    cx,
                    cy,
                    IMAGE_FLAGS(0),
                ) {
                    small = h.0 as isize;
                    CACHED_ICON_SMALL.store(small, Ordering::Relaxed);
                }
            }
            if small != 0 {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(small)),
                );
            }

            let mut big = CACHED_ICON_BIG.load(Ordering::Relaxed);
            if big == 0 {
                let cx = GetSystemMetrics(SM_CXICON).max(32);
                let cy = GetSystemMetrics(SM_CYICON).max(32);
                if let Ok(h) = LoadImageW(
                    Some(hinst),
                    PCWSTR(1usize as *const u16),
                    IMAGE_ICON,
                    cx,
                    cy,
                    IMAGE_FLAGS(0),
                ) {
                    big = h.0 as isize;
                    CACHED_ICON_BIG.store(big, Ordering::Relaxed);
                }
            }
            if big != 0 {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(big)),
                );
            }
        }
    }

    pub fn restore_and_focus(window: &slint::Window, always_on_top: bool, maximized: bool) {
        if let Some(hwnd) = hwnd_from_slint(window) {
            unsafe {
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, if maximized { SW_MAXIMIZE } else { SW_RESTORE });
                } else if maximized && !IsZoomed(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_MAXIMIZE);
                } else {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                }
                let _ = BringWindowToTop(hwnd);
                let _ = SetForegroundWindow(hwnd);
                // On tray / Medium->High wake Windows may still refuse foreground focus;
                // a brief TOPMOST bounce brings the window visually forward safely.
                if GetForegroundWindow() != hwnd {
                    let _ = SetWindowPos(
                        hwnd,
                        Some(HWND_TOPMOST),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
                    );
                    if !always_on_top {
                        let _ = SetWindowPos(
                            hwnd,
                            Some(HWND_NOTOPMOST),
                            0,
                            0,
                            0,
                            0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
                        );
                    }
                    let _ = SetForegroundWindow(hwnd);
                } else if always_on_top {
                    let _ = SetWindowPos(
                        hwnd,
                        Some(HWND_TOPMOST),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE,
                    );
                }
            }
        }
    }

    pub fn set_always_on_top(window: &slint::Window, enabled: bool) {
        if let Some(hwnd) = hwnd_from_slint(window) {
            unsafe {
                let insert_after = if enabled {
                    HWND_TOPMOST
                } else {
                    HWND_NOTOPMOST
                };
                let _ = SetWindowPos(
                    hwnd,
                    Some(insert_after),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE,
                );
            }
        }
    }

    pub fn is_rect_visible_on_any_monitor(x: i32, y: i32, w: i32, h: i32) -> bool {
        let rc = RECT {
            left: x,
            top: y,
            right: x.saturating_add(w.max(200)),
            bottom: y.saturating_add(h.max(150)),
        };
        unsafe {
            let hmon = MonitorFromRect(&rc, MONITOR_DEFAULTTONULL);
            if hmon.is_invalid() {
                return false;
            }
            let mut info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(hmon, &mut info).as_bool() {
                // Ensure the title bar area is reachable inside the monitor work area.
                let wa = info.rcWork;
                x < wa.right - 80
                    && rc.right > wa.left + 80
                    && y >= wa.top - 16
                    && y < wa.bottom - 60
            } else {
                true
            }
        }
    }

    pub fn capture_window_placement(
        window: &slint::Window,
    ) -> Option<(u32, u32, Option<i32>, Option<i32>, bool)> {
        let hwnd = hwnd_from_slint(window)?;
        unsafe {
            let maximized = IsZoomed(hwnd).as_bool();
            let mut wp = WINDOWPLACEMENT {
                length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
                ..Default::default()
            };
            if GetWindowPlacement(hwnd, &mut wp).is_ok() {
                let scale = window.scale_factor().max(0.5);
                if maximized || IsIconic(hwnd).as_bool() {
                    // Use the normal (restored) rect so unmaximizing returns to the right size.
                    let rc = wp.rcNormalPosition;
                    let phys_w = (rc.right - rc.left).max(0) as f32;
                    let phys_h = (rc.bottom - rc.top).max(0) as f32;
                    let logical_w = (phys_w / scale).round().clamp(760.0, 7680.0) as u32;
                    let logical_h = (phys_h / scale).round().clamp(500.0, 4320.0) as u32;
                    let mut x = rc.left;
                    let mut y = rc.top;
                    // rcNormalPosition is in workspace coords; convert to screen coords when possible.
                    let hmon = MonitorFromRect(&rc, MONITOR_DEFAULTTONULL);
                    if !hmon.is_invalid() {
                        let mut info = MONITORINFO {
                            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                            ..Default::default()
                        };
                        if GetMonitorInfoW(hmon, &mut info).as_bool() {
                            x += info.rcWork.left - info.rcMonitor.left;
                            y += info.rcWork.top - info.rcMonitor.top;
                        }
                    }
                    return Some((logical_w, logical_h, Some(x), Some(y), maximized));
                } else {
                    let logical = window.size().to_logical(scale);
                    let pos = window.position();
                    let w = logical.width.round().clamp(760.0, 7680.0) as u32;
                    let h = logical.height.round().clamp(500.0, 4320.0) as u32;
                    return Some((w, h, Some(pos.x), Some(pos.y), false));
                }
            }
            None
        }
    }

    pub fn maximize_window(window: &slint::Window) {
        if let Some(hwnd) = hwnd_from_slint(window) {
            unsafe {
                let _ = ShowWindow(hwnd, SW_MAXIMIZE);
            }
        }
    }

    pub fn trim_working_set() {
        unsafe {
            let process = windows::Win32::System::Threading::GetCurrentProcess();
            let _ = windows::Win32::System::Threading::SetProcessWorkingSetSize(
                process,
                usize::MAX,
                usize::MAX,
            );
        }
    }
}

pub fn detect_system_style(mode: ThemeMode) -> SystemStyle {
    #[cfg(windows)]
    {
        win::detect_system_style(mode)
    }
    #[cfg(not(windows))]
    {
        let mut s = SystemStyle::default();
        s.is_dark = !matches!(mode, ThemeMode::Light);
        s
    }
}

pub fn apply_window_style(window: &slint::Window, palette: ResolvedPalette, use_mica: bool) {
    #[cfg(windows)]
    {
        win::apply_window_style(window, palette, use_mica);
    }
    #[cfg(not(windows))]
    {
        let _ = (window, palette, use_mica);
    }
}

pub fn apply_window_icon(window: &slint::Window) {
    #[cfg(windows)]
    {
        win::apply_window_icon(window);
    }
    #[cfg(not(windows))]
    {
        let _ = window;
    }
}

pub fn restore_and_focus(window: &slint::Window, always_on_top: bool, maximized: bool) {
    #[cfg(windows)]
    {
        win::restore_and_focus(window, always_on_top, maximized);
    }
    #[cfg(not(windows))]
    {
        let _ = (window, always_on_top, maximized);
    }
}

pub fn capture_window_placement(
    window: &slint::Window,
) -> Option<(u32, u32, Option<i32>, Option<i32>, bool)> {
    #[cfg(windows)]
    {
        win::capture_window_placement(window)
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        None
    }
}

pub fn is_rect_visible_on_any_monitor(x: i32, y: i32, w: i32, h: i32) -> bool {
    #[cfg(windows)]
    {
        win::is_rect_visible_on_any_monitor(x, y, w, h)
    }
    #[cfg(not(windows))]
    {
        let _ = (x, y, w, h);
        true
    }
}

pub fn maximize_window(window: &slint::Window) {
    #[cfg(windows)]
    {
        win::maximize_window(window);
    }
    #[cfg(not(windows))]
    {
        let _ = window;
    }
}

pub fn set_always_on_top(window: &slint::Window, enabled: bool) {
    #[cfg(windows)]
    {
        win::set_always_on_top(window, enabled);
    }
    #[cfg(not(windows))]
    {
        let _ = (window, enabled);
    }
}

pub fn trim_working_set() {
    #[cfg(windows)]
    {
        win::trim_working_set();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsl_round_trips_reasonably() {
        for h in [0.0f32, 45.0, 120.0, 210.0, 275.0, 330.0] {
            let rgb = RgbColor::from_hsl(h, 70.0, 62.0);
            let (rh, rs, rl) = rgb.to_hsl();
            assert!((rh - h).abs() < 3.0, "h={h} rh={rh}");
            assert!((rs - 70.0).abs() < 3.0, "s=70 rs={rs}");
            assert!((rl - 62.0).abs() < 3.0, "l=62 rl={rl}");
        }
    }

    #[test]
    fn dark_mode_picks_accent_light2_from_ramp() {
        let mut bytes = [0u8; 32];
        // index 1 = AccentLight2 = soft lavender
        bytes[4] = 196;
        bytes[5] = 180;
        bytes[6] = 255;
        // index 4 = AccentDark1 = deep purple
        bytes[16] = 92;
        bytes[17] = 56;
        bytes[18] = 160;
        let ramp = AccentRamp::from_palette_bytes(&bytes).unwrap();
        let sys = SystemStyle {
            is_dark: true,
            accent_ramp: ramp,
            windows_build: 22631,
            mica_supported: true,
        };
        let resolved = resolve_palette(&Config::default(), sys);
        assert_eq!(resolved.accent, RgbColor::new(196, 180, 255));
        assert_eq!(resolved.on_accent, RgbColor::new(17, 17, 17));
    }

    #[test]
    fn light_mode_picks_accent_dark1_from_ramp() {
        let mut bytes = [0u8; 32];
        bytes[4] = 196;
        bytes[5] = 180;
        bytes[6] = 255;
        bytes[16] = 92;
        bytes[17] = 56;
        bytes[18] = 160;
        let ramp = AccentRamp::from_palette_bytes(&bytes).unwrap();
        let sys = SystemStyle {
            is_dark: false,
            accent_ramp: ramp,
            windows_build: 22631,
            mica_supported: true,
        };
        let resolved = resolve_palette(&Config::default(), sys);
        assert_eq!(resolved.accent, RgbColor::new(92, 56, 160));
        assert_eq!(resolved.on_accent, RgbColor::new(255, 255, 255));
    }
}
