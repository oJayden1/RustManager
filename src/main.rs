#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app_info;
mod cli;
mod config;
mod platform;
mod telemetry;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::winit_030::winit::dpi::{LogicalSize, PhysicalPosition};
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::window::WindowAttributes;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{
    CloseRequestResponse, ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer,
    Timer, TimerMode, VecModel,
};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::app_info::{protected_install_path, APP_NAME, APP_VERSION};
use crate::cli::{should_relaunch_elevated, CliArgs};
use crate::config::{ActiveTab, Config, StartupPrivilege, ThemeMode, ThemePreset};
use crate::platform::hotkey::HotkeyHook;
use crate::platform::icons::RawIcon;
use crate::platform::integration::{self, IfeoStatus};
use crate::platform::single_instance::{InstanceAcquisition, IpcCommand, PrimaryInstance};
use crate::platform::win32_style;
use crate::telemetry::processes::{
    self, format_bytes, format_rate, ProcessPriority, ProcessSortColumn,
};
use crate::telemetry::sensors::{
    build_svg_paths, format_mbps, format_uptime, temp_severity, PerfSnapshot,
};
use crate::telemetry::services::{
    self, ServiceAction, ServiceEntry, ServiceFilter, ServiceSortColumn, ServiceStartupType,
};
use crate::telemetry::startup::{self, StartupEntry, StartupFilter, StartupSortColumn};
use crate::telemetry::{StatusBarSummary, TelemetrySnapshot, TelemetryWorker, WorkerCommand};

slint::include_modules!();

fn theme_mode_label(mode: ThemeMode) -> &'static str {
    match mode {
        ThemeMode::System => "System",
        ThemeMode::Dark => "Dark",
        ThemeMode::Light => "Light",
    }
}

fn next_theme_mode(mode: ThemeMode) -> ThemeMode {
    match mode {
        ThemeMode::System => ThemeMode::Dark,
        ThemeMode::Dark => ThemeMode::Light,
        ThemeMode::Light => ThemeMode::System,
    }
}

/// Zero-dependency Win32 clipboard writer (UTF-16 `CF_UNICODETEXT`).
#[cfg(windows)]
fn copy_to_clipboard(text: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    // Clipboard functions live under Win32_System_DataExchange / User32; invoke cleanly via powershell? No — never spawn!
    // Use tiny direct user32 externs so we keep zero extra windows feature churn.
    unsafe extern "system" {
        fn OpenClipboard(hwnd: *mut core::ffi::c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, hmem: HGLOBAL) -> HANDLE;
        fn CloseClipboard() -> i32;
    }
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("Could not open clipboard.".into());
        }
        let _ = EmptyClipboard();
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, bytes) else {
            let _ = CloseClipboard();
            return Err("Clipboard allocation failed.".into());
        };
        let dst = GlobalLock(hmem) as *mut u16;
        if !dst.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            let _ = GlobalUnlock(hmem);
            let _ = SetClipboardData(CF_UNICODETEXT, hmem);
        }
        let _ = CloseClipboard();
        Ok(())
    }
}

#[cfg(not(windows))]
fn copy_to_clipboard(_text: &str) -> Result<(), String> {
    Err("Clipboard is Windows-only.".into())
}

/// Loads the embedded custom app icon (Win32 resource ID 1) for the system tray.
fn load_tray_icon() -> Icon {
    #[cfg(windows)]
    {
        if let Ok(icon) = Icon::from_resource(1, None) {
            return icon;
        }
    }
    if let Ok(icon) = Icon::from_path(r"Assets\icon.ico", None) {
        return icon;
    }
    // Last-resort 16x16 solid accent RGBA fallback so missing resource never panics.
    let mut rgba = vec![0u8; 16 * 16 * 4];
    for px in rgba.chunks_exact_mut(4) {
        px.copy_from_slice(&[138, 108, 240, 255]);
    }
    Icon::from_rgba(rgba, 16, 16).expect("valid fallback tray icon")
}

fn error_log_path() -> std::path::PathBuf {
    Config::config_path()
        .parent()
        .map(|p| p.join("last_error.log"))
        .unwrap_or_else(|| std::path::PathBuf::from("last_error.log"))
}

fn append_diag_log(line: &str) {
    let path = error_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        use std::io::Write;
        let _ = writeln!(file, "{line}");
    }
}

fn write_fatal_log_and_alert(title: &str, details: &str) {
    let path = error_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, details);
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let body = format!("{details}\n\nLog saved to:\n{}", path.display());
        let body_w: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();
        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = MessageBoxW(
                None,
                PCWSTR(body_w.as_ptr()),
                PCWSTR(title_w.as_ptr()),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("{title}: {details}");
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".into());
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "Unexpected panic".into()
        };
        write_fatal_log_and_alert(
            &format!("{APP_NAME} — Startup Error"),
            &format!("{APP_NAME} v{APP_VERSION} panicked at {loc}:\n{msg}"),
        );
    }));
}

fn sync_theme_and_dwm(ui: &AppWindow, cfg: &Config) -> win32_style::ResolvedPalette {
    let sys_style = win32_style::detect_system_style(cfg.theme);
    let palette = win32_style::resolve_palette(cfg, sys_style);
    let use_mica = cfg.use_mica && palette.mica_supported;

    let theme = ui.global::<Theme>();
    theme.set_is_dark(palette.is_dark);
    theme.set_use_mica(use_mica);
    theme.set_use_amoled(palette.use_amoled);
    theme.set_accent(palette.accent.to_slint());
    theme.set_accent_hover(palette.accent_hover.to_slint());
    theme.set_accent_pressed(palette.accent_pressed.to_slint());
    theme.set_accent_subtle(palette.accent.with_alpha(if palette.is_dark { 0x2a } else { 0x1c }));
    theme.set_on_accent(palette.on_accent.to_slint());

    ui.set_mica_supported(palette.mica_supported);
    ui.set_windows_build(palette.windows_build as i32);
    ui.set_use_mica(use_mica);
    ui.set_theme_label(theme_mode_label(cfg.theme).into());
    ui.set_theme_preset_index(cfg.theme_preset.as_index());
    ui.set_refresh_ms(cfg.refresh_interval_ms as i32);
    ui.set_custom_hue(cfg.custom_hue);
    ui.set_custom_sat(cfg.custom_sat);
    ui.set_custom_light(cfg.custom_light);
    ui.set_custom_hex(
        win32_style::RgbColor::from_hsl(cfg.custom_hue, cfg.custom_sat, cfg.custom_light)
            .to_hex()
            .into(),
    );
    ui.set_system_accent_hex(palette.accent.to_hex().into());

    win32_style::apply_window_style(ui.window(), palette, use_mica);
    win32_style::apply_window_icon(ui.window());
    win32_style::set_always_on_top(ui.window(), cfg.always_on_top);
    palette
}

fn sync_integration_state(ui: &AppWindow, cfg: &Config, hotkey_active: bool) {
    let ifeo = integration::get_ifeo_status();
    ui.set_is_elevated(integration::is_elevated());
    ui.set_start_minimized(cfg.start_minimized);
    ui.set_ctrl_shift_esc_hook(cfg.ctrl_shift_esc_hook);
    ui.set_hotkey_active(hotkey_active);
    ui.set_run_as_admin(cfg.run_as_admin);
    ui.set_startup_task_enabled(integration::is_startup_task_enabled());
    ui.set_startup_task_elevated(cfg.startup_privilege == StartupPrivilege::Elevated);
    let pf = protected_install_path();
    ui.set_protected_path_text(pf.to_string_lossy().into_owned().into());
    ui.set_installed_in_pf(pf.is_file());
    ui.set_ifeo_status_label(ifeo.label().into());
    ui.set_ifeo_is_active(!matches!(ifeo, IfeoStatus::Default));
    ui.set_manual_revert_cmd(integration::MANUAL_REVERT_COMMAND.into());
}

fn format_opt_temp(t: Option<f32>) -> String {
    t.map(|v| format!("{:.0}°C", v.round()))
        .unwrap_or_else(|| "—".into())
}

fn format_opt_watts(w: Option<f32>) -> String {
    w.map(|v| format!("{v:.1} W"))
        .unwrap_or_else(|| "—".into())
}

fn format_opt_ghz(g: Option<f32>) -> String {
    g.map(|v| format!("{v:.2} GHz"))
        .unwrap_or_else(|| "—".into())
}

fn format_opt_mhz(m: Option<u32>) -> String {
    m.map(|v| format!("{v} MHz"))
        .unwrap_or_else(|| "—".into())
}

fn apply_summary_bar(ui: &AppWindow, s: &StatusBarSummary) {
    let pct_level = |pct: f32| -> i32 {
        if pct >= 90.0 {
            2
        } else if pct >= 80.0 {
            1
        } else {
            0
        }
    };
    let cpu_pct = s.cpu_pct.clamp(0.0, 100.0);
    let mem_pct = s.mem_util_pct.clamp(0.0, 100.0);
    let disk_pct = s.disk_active_pct.clamp(0.0, 100.0);
    let gpu_pct = s.gpu_pct.clamp(0.0, 100.0);

    ui.set_bar_cpu(format!("{:.0}%", cpu_pct).into());
    ui.set_bar_cpu_level(pct_level(cpu_pct));
    ui.set_bar_cpu_temp(format_opt_temp(s.cpu_temp_c).into());
    ui.set_bar_cpu_temp_level(temp_severity(s.cpu_temp_c, 75.0, 88.0));
    if s.mem_total_bytes > 0 {
        ui.set_bar_ram(
            format!(
                "{} / {}",
                format_bytes(s.mem_used_bytes),
                format_bytes(s.mem_total_bytes)
            )
            .into(),
        );
        ui.set_bar_mem_pct(format!("{:.0}%", mem_pct).into());
        ui.set_bar_mem_level(pct_level(mem_pct));
    }
    ui.set_bar_disk_pct(format!("{:.0}%", disk_pct).into());
    ui.set_bar_disk_level(pct_level(disk_pct));
    ui.set_bar_gpu(format!("{:.0}%", gpu_pct).into());
    ui.set_bar_gpu_level(pct_level(gpu_pct));
    ui.set_bar_gpu_temp(format_opt_temp(s.gpu_temp_c).into());
    ui.set_bar_gpu_temp_level(temp_severity(s.gpu_temp_c, 75.0, 88.0));
}

fn perf_snapshot_to_slint(p: &PerfSnapshot, chart_w: f32, chart_h: f32) -> PerfData {
    let (cpu_line, cpu_fill) = build_svg_paths(&p.cpu_samples, chart_w, chart_h);
    let (mem_line, mem_fill) = build_svg_paths(&p.mem_samples, chart_w, chart_h);
    let (gpu0_line, gpu0_fill) = build_svg_paths(&p.gpu0_samples, chart_w, chart_h);
    let (gpu1_line, gpu1_fill) = build_svg_paths(&p.gpu1_samples, chart_w, chart_h);
    let (disk_line, disk_fill) = build_svg_paths(&p.disk_samples, chart_w, chart_h);
    let (net_line, net_fill) = build_svg_paths(&p.net_samples, chart_w, chart_h);

    let max_drive_temp = p.drive_temps.iter().map(|d| d.temp_c as f32).reduce(f32::max);
    let drive_temp_level = temp_severity(max_drive_temp, 60.0, 75.0);

    let drive_temps_text = if p.drive_temps.is_empty() {
        "—".into()
    } else {
        p.drive_temps
            .iter()
            .map(|d| format!("{} — {}°C", d.name, d.temp_c))
            .collect::<Vec<_>>()
            .join("  •  ")
    };

    let format_gpu = |g: &crate::telemetry::sensors::GpuSnapshot| {
        let vram = if g.vram_total_bytes > 0 {
            format!(
                "{} / {}",
                format_bytes(g.vram_used_bytes),
                format_bytes(g.vram_total_bytes)
            )
        } else {
            "—".into()
        };
        let fan = match (g.fan_pct, g.fan_rpm) {
            (Some(pct), Some(rpm)) => format!("{pct}% ({rpm} RPM)"),
            (Some(pct), None) => format!("{pct}%"),
            (None, Some(rpm)) => format!("{rpm} RPM"),
            (None, None) => "—".into(),
        };
        let vendor = if g.vendor.is_empty() {
            "GPU".into()
        } else {
            g.vendor.clone()
        };
        (vram, fan, vendor)
    };

    let (g0_vram, g0_fan, g0_vendor) = format_gpu(&p.gpu0);
    let g1_ref = p.gpu1.as_ref();
    let (g1_vram, g1_fan, g1_vendor) = match g1_ref {
        Some(g) => format_gpu(g),
        None => ("—".into(), "—".into(), "GPU".into()),
    };

    let mut sensors = Vec::new();
    if p.gpu0.nvml_active || g1_ref.map(|g| g.nvml_active).unwrap_or(false) {
        sensors.push("NVML");
    }
    if p.hwinfo_active {
        sensors.push("HWiNFO SM2");
    }
    if p.pawnio_detected {
        sensors.push("PawnIO");
    }
    if !p.drive_temps.is_empty() {
        sensors.push("NVMe IOCTL");
    }
    let sensor_status_text = if sensors.is_empty() {
        "Sensors: DXGI / PDH".into()
    } else {
        format!("Sensors: {}", sensors.join(" • "))
    };

    PerfData {
        cpu_brand: p.cpu_brand.clone().into(),
        cpu_util_text: format!("{:.1}%", p.cpu_util_pct).into(),
        cpu_clock_text: format_opt_ghz(p.cpu_clock_ghz).into(),
        cpu_base_text: format_opt_ghz(p.cpu_base_ghz).into(),
        cpu_temp_text: format_opt_temp(p.cpu_temp_c).into(),
        cpu_temp_level: temp_severity(p.cpu_temp_c, 75.0, 88.0),
        cpu_power_text: format_opt_watts(p.cpu_power_w).into(),
        cpu_temp_source: p.cpu_temp_source.clone().into(),
        cpu_sensor_status: p.cpu_sensor_status.clone().into(),
        cpu_cores_text: format!("{}C / {}T", p.cpu_cores_physical, p.cpu_cores_logical).into(),
        cpu_processes_text: p.process_count.to_string().into(),
        cpu_threads_text: p.threads_count.to_string().into(),
        cpu_handles_text: p.handles_count.to_string().into(),
        uptime_text: format_uptime(p.uptime_secs).into(),
        cpu_line: cpu_line.into(),
        cpu_fill: cpu_fill.into(),
        cpu_core_utils: ModelRc::new(VecModel::from(p.cpu_per_core.clone())),

        mem_util_text: format!("{:.0}%", p.mem_util_pct).into(),
        mem_util_ratio: (p.mem_util_pct / 100.0).clamp(0.0, 1.0),
        mem_used_text: format_bytes(p.mem_used_bytes).into(),
        mem_total_text: format_bytes(p.mem_total_bytes).into(),
        mem_avail_text: format_bytes(p.mem_avail_bytes).into(),
        mem_commit_text: format!(
            "{} / {}",
            format_bytes(p.mem_commit_used_bytes),
            format_bytes(p.mem_commit_total_bytes)
        )
        .into(),
        mem_speed_text: p
            .mem_speed_mts
            .map(|m| format!("{m} MT/s"))
            .unwrap_or_else(|| "—".into())
            .into(),
        mem_line: mem_line.into(),
        mem_fill: mem_fill.into(),

        gpu0_name: p.gpu0.name.clone().into(),
        gpu0_vendor: g0_vendor.into(),
        gpu0_util_text: format!("{:.0}%", p.gpu0.util_pct).into(),
        gpu0_vram_text: g0_vram.into(),
        gpu0_temp_text: format_opt_temp(p.gpu0.temp_c).into(),
        gpu0_temp_level: temp_severity(p.gpu0.temp_c, 75.0, 88.0),
        gpu0_hotspot_text: format_opt_temp(p.gpu0.hotspot_temp_c).into(),
        gpu0_core_clock_text: format_opt_mhz(p.gpu0.core_clock_mhz).into(),
        gpu0_mem_clock_text: format_opt_mhz(p.gpu0.mem_clock_mhz).into(),
        gpu0_power_text: format_opt_watts(p.gpu0.power_watts).into(),
        gpu0_fan_text: g0_fan.into(),
        gpu0_line: gpu0_line.into(),
        gpu0_fill: gpu0_fill.into(),

        gpu1_present: g1_ref.is_some(),
        gpu1_name: g1_ref.map(|g| g.name.clone()).unwrap_or_default().into(),
        gpu1_vendor: g1_vendor.into(),
        gpu1_util_text: g1_ref
            .map(|g| format!("{:.0}%", g.util_pct))
            .unwrap_or_else(|| "—".into())
            .into(),
        gpu1_vram_text: g1_vram.into(),
        gpu1_temp_text: format_opt_temp(g1_ref.and_then(|g| g.temp_c)).into(),
        gpu1_temp_level: temp_severity(g1_ref.and_then(|g| g.temp_c), 75.0, 88.0),
        gpu1_hotspot_text: format_opt_temp(g1_ref.and_then(|g| g.hotspot_temp_c)).into(),
        gpu1_core_clock_text: format_opt_mhz(g1_ref.and_then(|g| g.core_clock_mhz)).into(),
        gpu1_mem_clock_text: format_opt_mhz(g1_ref.and_then(|g| g.mem_clock_mhz)).into(),
        gpu1_power_text: format_opt_watts(g1_ref.and_then(|g| g.power_watts)).into(),
        gpu1_fan_text: g1_fan.into(),
        gpu1_line: gpu1_line.into(),
        gpu1_fill: gpu1_fill.into(),

        disk_active_text: format!("{:.0}%", p.disk_active_pct).into(),
        disk_read_text: format_rate(p.disk_read_bps).into(),
        disk_write_text: format_rate(p.disk_write_bps).into(),
        drive_temps_text: drive_temps_text.into(),
        drive_temp_level,
        disk_line: disk_line.into(),
        disk_fill: disk_fill.into(),

        net_adapter_name: p.net_adapter_name.clone().into(),
        net_ip_text: p.net_ip_v4.clone().into(),
        net_recv_text: format_mbps(p.net_recv_bps).into(),
        net_send_text: format_mbps(p.net_send_bps).into(),
        net_max_label: p.net_max_label.clone().into(),
        net_line: net_line.into(),
        net_fill: net_fill.into(),

        chart_w: chart_w.max(10.0),
        chart_h: chart_h.max(10.0),

        sensor_status_text: sensor_status_text.into(),
    }
}

/// Updates an existing `ModelRc` backed by `VecModel` in-place so `ListView` keeps scroll position & selection,
/// skipping unchanged rows to avoid redundant Slint re-bindings and repaints.
fn sync_model_rc<T: Clone + PartialEq + 'static>(model_rc: &ModelRc<T>, next: Vec<T>) {
    if let Some(model) = model_rc.as_any().downcast_ref::<VecModel<T>>() {
        let cur_len = model.row_count();
        let new_len = next.len();
        let common = cur_len.min(new_len);
        for (i, item) in next.into_iter().enumerate() {
            if i < common {
                if model.row_data(i).as_ref() != Some(&item) {
                    model.set_row_data(i, item);
                }
            } else {
                model.push(item);
            }
        }
        while model.row_count() > new_len {
            model.remove(model.row_count() - 1);
        }
    }
}

thread_local! {
    static AOT_MENU_ITEM: RefCell<Option<CheckMenuItem>> = const { RefCell::new(None) };
    static TRAY_ICON: RefCell<Option<TrayIcon>> = const { RefCell::new(None) };
    static UI_ICON_CACHE: RefCell<HashMap<String, Image>> = RefCell::new(HashMap::new());
    static STATUS_TIMER_PROCESS: RefCell<Option<Timer>> = const { RefCell::new(None) };
    static STATUS_TIMER_STARTUP: RefCell<Option<Timer>> = const { RefCell::new(None) };
    static STATUS_TIMER_SERVICE: RefCell<Option<Timer>> = const { RefCell::new(None) };
    static STATUS_TIMER_SETTINGS: RefCell<Option<Timer>> = const { RefCell::new(None) };
}

fn schedule_status_clear(
    slot: &'static std::thread::LocalKey<RefCell<Option<Timer>>>,
    ui: &AppWindow,
    is_error: bool,
    clear_fn: fn(&AppWindow),
) {
    let delay = Duration::from_secs(if is_error { 7 } else { 4 });
    let weak = ui.as_weak();
    slot.with(|cell| {
        let mut opt = cell.borrow_mut();
        let timer = opt.get_or_insert_with(Timer::default);
        timer.stop();
        timer.start(TimerMode::SingleShot, delay, move || {
            if let Some(ui) = weak.upgrade() {
                clear_fn(&ui);
            }
        });
    });
}

fn set_process_status(ui: &AppWindow, msg: impl Into<slint::SharedString>, is_error: bool) {
    ui.set_process_status_error(is_error);
    ui.set_process_status(msg.into());
    schedule_status_clear(&STATUS_TIMER_PROCESS, ui, is_error, |u| {
        u.set_process_status("".into());
        u.set_process_status_error(false);
    });
}

fn set_startup_status(ui: &AppWindow, msg: impl Into<slint::SharedString>, is_error: bool) {
    ui.set_startup_status_error(is_error);
    ui.set_startup_status(msg.into());
    schedule_status_clear(&STATUS_TIMER_STARTUP, ui, is_error, |u| {
        u.set_startup_status("".into());
        u.set_startup_status_error(false);
    });
}

fn set_service_status(ui: &AppWindow, msg: impl Into<slint::SharedString>, is_error: bool) {
    ui.set_service_status_error(is_error);
    ui.set_service_status(msg.into());
    schedule_status_clear(&STATUS_TIMER_SERVICE, ui, is_error, |u| {
        u.set_service_status("".into());
        u.set_service_status_error(false);
    });
}

fn set_settings_status(ui: &AppWindow, msg: impl Into<slint::SharedString>, is_error: bool) {
    ui.set_settings_status_error(is_error);
    ui.set_settings_status(msg.into());
    schedule_status_clear(&STATUS_TIMER_SETTINGS, ui, is_error, |u| {
        u.set_settings_status("".into());
        u.set_settings_status_error(false);
    });
}

fn save_window_placement(ui: &AppWindow, cfg: &Arc<Mutex<Config>>) {
    if let Some((w, h, x, y, maximized)) = win32_style::capture_window_placement(ui.window()) {
        let mut guard = cfg.lock().unwrap();
        guard.window_width = w;
        guard.window_height = h;
        if let (Some(px), Some(py)) = (x, y) {
            guard.window_x = Some(px);
            guard.window_y = Some(py);
        }
        guard.window_maximized = maximized;
        let _ = guard.save();
    }
}

fn resolve_ui_icon(icon_key: &str, raw: Option<&RawIcon>) -> (Image, bool) {
    let Some(raw) = raw else {
        return (Image::default(), false);
    };
    UI_ICON_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if let Some(img) = map.get(icon_key) {
            return (img.clone(), true);
        }
        let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&raw.rgba, raw.width, raw.height);
        let img = Image::from_rgba8(buf);
        if !icon_key.is_empty() {
            map.insert(icon_key.to_string(), img.clone());
        }
        (img, true)
    })
}

fn prune_ui_icon_cache(live_keys: &std::collections::HashSet<String>) {
    UI_ICON_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if map.len() > 256 {
            map.retain(|k, _| live_keys.contains(k));
        }
    });
}

fn clear_ui_icon_cache() {
    UI_ICON_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        map.clear();
        map.shrink_to_fit();
    });
}

fn show_window(
    ui: &AppWindow,
    cfg: &Config,
    worker: &TelemetryWorker,
    tab: Option<ActiveTab>,
) {
    if let Some(t) = tab {
        ui.set_active_tab(t.as_index());
        worker.send(WorkerCommand::SetActiveTab(t));
    }
    let _ = ui.show();
    let _ = sync_theme_and_dwm(ui, cfg);
    win32_style::restore_and_focus(ui.window(), cfg.always_on_top, cfg.window_maximized);
    worker.send(WorkerCommand::SetVisible(true));
    worker.send(WorkerCommand::RefreshOnce);
}

fn hide_window(ui: &AppWindow, cfg: &Arc<Mutex<Config>>, worker: &TelemetryWorker) {
    save_window_placement(ui, cfg);
    worker.send(WorkerCommand::SetVisible(false));
    clear_ui_icon_cache();
    let _ = ui.hide();
    win32_style::trim_working_set();
}

fn main() {
    install_panic_hook();
    if let Err(err) = run() {
        write_fatal_log_and_alert(
            &format!("{APP_NAME} — Startup Error"),
            &format!("{APP_NAME} v{APP_VERSION} failed to start:\n{err}"),
        );
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = CliArgs::parse_from_env();
    let diag = |stage: &str| {
        if args.diag {
            append_diag_log(&format!(
                "[pid={} elevated={}] {stage}",
                std::process::id(),
                integration::is_elevated()
            ));
        }
    };
    diag("startup");

    // Emergency CLI revert for IFEO taskmgr.exe override.
    if args.restore_taskmgr {
        let mut cfg = Config::load();
        if !integration::is_elevated() {
            let _ = integration::relaunch_elevated(&["--restore-taskmgr"]);
            return Ok(());
        }
        let _ = integration::disable_ifeo_override(&mut cfg);
        return Ok(());
    }

    // CLI protected install to C:\Program Files\RustManager\RustManager.exe (+ Start Menu shortcut).
    if args.install_program_files {
        if !integration::is_elevated() {
            let _ = integration::relaunch_elevated(&["--install-program-files"]);
            return Ok(());
        }
        let _ = integration::install_to_program_files();
        return Ok(());
    }

    // Explicit cleanup helper for removing the all-users Start Menu shortcut.
    if args.remove_start_menu_shortcut {
        if !integration::is_elevated() {
            let _ = integration::relaunch_elevated(&["--remove-start-menu-shortcut"]);
            return Ok(());
        }
        let _ = integration::remove_start_menu_shortcut();
        return Ok(());
    }

    if args.quit {
        let _ = PrimaryInstance::send_external(&IpcCommand::Quit);
        return Ok(());
    }

    let initial_cfg = Config::load();
    diag("config_loaded");

    // Acquire single-instance guard BEFORE any UAC relaunch so waking an already-running
    // elevated tray instance from Explorer/Start Menu never triggers a redundant UAC prompt.
    let mut primary = match PrimaryInstance::acquire_or_signal(IpcCommand::Show(args.tab))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?
    {
        InstanceAcquisition::SecondarySent => return Ok(()),
        InstanceAcquisition::Primary(p) => p,
    };
    diag("single_instance_primary");

    // Optional "Always Run as Administrator" relaunch with strict loop guard.
    if should_relaunch_elevated(initial_cfg.run_as_admin, integration::is_elevated(), &args) {
        let mut fwd = Vec::new();
        if args.minimized {
            fwd.push("--minimized");
        }
        if let Some(tab) = args.tab {
            fwd.push("--tab");
            fwd.push(tab.as_str());
        }
        // Release primary mutex before launching the elevated child.
        drop(primary);
        if integration::relaunch_elevated(&fwd).is_ok() {
            return Ok(());
        }
        // User cancelled UAC or launch failed — re-acquire and continue unelevated.
        primary = match PrimaryInstance::acquire_or_signal(IpcCommand::Show(args.tab))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?
        {
            InstanceAcquisition::SecondarySent => return Ok(()),
            InstanceAcquisition::Primary(p) => p,
        };
    }

    let start_minimized = args.minimized || initial_cfg.start_minimized;
    let initial_tab = args.tab.unwrap_or(initial_cfg.default_tab);

    let saved_w = initial_cfg.window_width;
    let saved_h = initial_cfg.window_height;
    let saved_pos = initial_cfg.window_x.zip(initial_cfg.window_y).filter(|&(x, y)| {
        win32_style::is_rect_visible_on_any_monitor(x, y, saved_w as i32, saved_h as i32)
    });
    let start_maximized = initial_cfg.window_maximized;

    slint::BackendSelector::new()
        .backend_name("winit".into())
        .with_winit_window_attributes_hook(move |attrs: WindowAttributes| {
            let mut a = attrs
                .with_transparent(true)
                .with_visible(!start_minimized)
                .with_inner_size(LogicalSize::new(saved_w as f64, saved_h as f64));
            if let Some((x, y)) = saved_pos {
                a = a.with_position(PhysicalPosition::new(x, y));
            }
            a
        })
        .select()?;

    let ui = AppWindow::new()?;
    diag("window_created");
    ui.window()
        .set_size(slint::LogicalSize::new(saved_w as f32, saved_h as f32));
    ui.set_app_name(APP_NAME.into());
    ui.set_app_version(APP_VERSION.into());
    ui.set_active_tab(initial_tab.as_index());
    ui.set_nav_collapsed(initial_cfg.nav_collapsed);
    ui.set_pin_on_top(initial_cfg.always_on_top);
    ui.set_close_to_tray(initial_cfg.close_to_tray);
    ui.set_process_grouped(initial_cfg.group_processes_by_app);

    // Persistent VecModels so refresh preserves scroll position & selection.
    let proc_model = Rc::new(VecModel::<ProcessRowData>::default());
    ui.set_process_rows(ModelRc::from(proc_model.clone()));
    let startup_model = Rc::new(VecModel::<StartupRowData>::default());
    ui.set_startup_rows(ModelRc::from(startup_model.clone()));
    let service_model = Rc::new(VecModel::<ServiceRowData>::default());
    ui.set_service_rows(ModelRc::from(service_model.clone()));

    let cfg = Arc::new(Mutex::new(initial_cfg.clone()));
    let last_perf: Arc<Mutex<Option<PerfSnapshot>>> = Arc::new(Mutex::new(None));
    let chart_size: Arc<Mutex<(f32, f32)>> = Arc::new(Mutex::new((760.0, 260.0)));

    let ui_weak_worker = ui.as_weak();
    let last_perf_worker = Arc::clone(&last_perf);
    let chart_size_worker = Arc::clone(&chart_size);
    let worker = Arc::new(TelemetryWorker::spawn(
        !start_minimized,
        initial_tab,
        Duration::from_millis(initial_cfg.refresh_interval_ms),
        initial_cfg.group_processes_by_app,
        move |snapshot: TelemetrySnapshot| {
            let weak = ui_weak_worker.clone();
            let last_perf_in = Arc::clone(&last_perf_worker);
            let chart_size_in = Arc::clone(&chart_size_worker);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    apply_summary_bar(&ui, &snapshot.summary);
                    ui.set_process_total_count(snapshot.total_process_count as i32);

                    if let Some(procs) = snapshot.processes {
                        let mut live_icon_keys = std::collections::HashSet::with_capacity(procs.len());
                        let mapped: Vec<ProcessRowData> = procs
                            .into_iter()
                            .map(|p| {
                                if !p.icon_key.is_empty() {
                                    live_icon_keys.insert(p.icon_key.clone());
                                }
                                let (icon, has_icon) =
                                    resolve_ui_icon(&p.icon_key, p.icon.as_deref());
                                let is_critical = processes::is_critical_process(p.pid, &p.name);
                                let is_restart_only = processes::is_restart_only_process(&p.name);
                                let can_restart =
                                    processes::is_restart_supported(p.pid, &p.name, &p.exe_path);
                                ProcessRowData {
                                    pid: p.pid as i32,
                                    name: p.name.into(),
                                    status: p.status.into(),
                                    efficiency_mode: p.efficiency_mode,
                                    is_suspended: p.is_suspended,
                                    cpu_text: format!("{:.1}%", p.cpu_pct).into(),
                                    mem_text: format_bytes(p.memory_bytes).into(),
                                    disk_text: format_rate(p.disk_bps).into(),
                                    gpu_text: if p.gpu_pct >= 0.1 {
                                        format!("{:.1}%", p.gpu_pct).into()
                                    } else {
                                        "0%".into()
                                    },
                                    exe_path: p.exe_path.into(),
                                    icon,
                                    has_icon,
                                    cpu_high: p.cpu_pct >= 5.0,
                                    group_count: p.group_count as i32,
                                    is_critical,
                                    is_restart_only,
                                    can_restart,
                                    is_group_child: p.is_group_child,
                                    is_expanded: p.is_expanded,
                                }
                            })
                            .collect();
                        prune_ui_icon_cache(&live_icon_keys);
                        sync_model_rc(&ui.get_process_rows(), mapped);
                    }

                    if let Some(perf) = snapshot.perf {
                        let (cw, ch) = *chart_size_in.lock().unwrap();
                        ui.set_perf_data(perf_snapshot_to_slint(&perf, cw, ch));
                        *last_perf_in.lock().unwrap() = Some(perf);
                    }
                }
            });
        },
    ));

    // Global live Ctrl+Shift+Esc hotkey hook (keeps manual Windows Task Manager untouched)
    let hotkey_slot: Arc<Mutex<Option<HotkeyHook>>> = Arc::new(Mutex::new(None));
    let make_hotkey_trigger = {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        let cfg_c = Arc::clone(&cfg);
        move || -> Arc<dyn Fn() + Send + Sync + 'static> {
            let weak_in = weak.clone();
            let worker_in = Arc::clone(&worker_c);
            let cfg_in = Arc::clone(&cfg_c);
            Arc::new(move || {
                let w = weak_in.clone();
                let wk = Arc::clone(&worker_in);
                let cf = Arc::clone(&cfg_in);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        let guard = cf.lock().unwrap();
                        show_window(&ui, &guard, &wk, None);
                    }
                });
            })
        }
    };

    if initial_cfg.ctrl_shift_esc_hook {
        match HotkeyHook::start(make_hotkey_trigger()) {
            Ok(hook) => {
                *hotkey_slot.lock().unwrap() = Some(hook);
                // If upgrading from v0.1.0 with the legacy RustManager IFEO override still active
                // and running elevated, automatically remove it so Start Menu / Search immediately
                // opens real Windows Task Manager while Ctrl+Shift+Esc uses the live hook.
                if integration::is_elevated()
                    && matches!(integration::get_ifeo_status(), IfeoStatus::RustManager(_))
                {
                    let mut guard = cfg.lock().unwrap();
                    let _ = integration::disable_ifeo_override(&mut guard);
                }
            }
            Err(msg) => {
                set_settings_status(&ui, msg, true);
            }
        }
    }

    let _palette = {
        let guard = cfg.lock().unwrap();
        let hk_active = hotkey_slot.lock().unwrap().is_some();
        sync_integration_state(&ui, &guard, hk_active);
        diag("integration_synced");
        let p = sync_theme_and_dwm(&ui, &guard);
        diag("theme_synced");
        p
    };

    // Native system tray icon & context menu
    let tray_menu = Menu::new();
    let item_open = MenuItem::new(format!("Open {APP_NAME}"), true, None);
    let item_processes = MenuItem::new("Processes", true, None);
    let item_performance = MenuItem::new("Performance", true, None);
    let item_aot = CheckMenuItem::new("Always on Top", true, initial_cfg.always_on_top, None);
    let item_restore_tm = MenuItem::new("Restore Default Task Manager", true, None);
    let item_quit = MenuItem::new(format!("Quit {APP_NAME}"), true, None);
    tray_menu.append(&item_open)?;
    tray_menu.append(&PredefinedMenuItem::separator())?;
    tray_menu.append(&item_processes)?;
    tray_menu.append(&item_performance)?;
    tray_menu.append(&item_aot)?;
    tray_menu.append(&PredefinedMenuItem::separator())?;
    tray_menu.append(&item_restore_tm)?;
    tray_menu.append(&PredefinedMenuItem::separator())?;
    tray_menu.append(&item_quit)?;

    let tray_icon = TrayIconBuilder::new()
        .with_tooltip(APP_NAME)
        .with_icon(load_tray_icon())
        .with_menu(Box::new(tray_menu))
        .with_menu_on_left_click(false)
        .build()?;
    TRAY_ICON.with(|slot| *slot.borrow_mut() = Some(tray_icon));
    diag("tray_ready");

    let id_open = item_open.id().clone();
    let id_processes = item_processes.id().clone();
    let id_performance = item_performance.id().clone();
    let id_aot = item_aot.id().clone();
    let id_restore_tm = item_restore_tm.id().clone();
    let id_quit = item_quit.id().clone();
    AOT_MENU_ITEM.with(|slot| *slot.borrow_mut() = Some(item_aot.clone()));

    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        let cfg_c = Arc::clone(&cfg);
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let weak_inner = weak.clone();
                let worker_inner = Arc::clone(&worker_c);
                let cfg_inner = Arc::clone(&cfg_c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_inner.upgrade() {
                        let guard = cfg_inner.lock().unwrap();
                        show_window(&ui, &guard, &worker_inner, None);
                    }
                });
            }
        }));
    }

    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let target_id = event.id;
            let weak_inner = weak.clone();
            let worker_inner = Arc::clone(&worker_c);
            let cfg_inner = Arc::clone(&cfg_c);
            let hk_inner = Arc::clone(&hk_c);
            let id_open = id_open.clone();
            let id_processes = id_processes.clone();
            let id_performance = id_performance.clone();
            let id_aot = id_aot.clone();
            let id_restore_tm = id_restore_tm.clone();
            let id_quit = id_quit.clone();

            let _ = slint::invoke_from_event_loop(move || {
                if target_id == id_quit {
                    if let Some(ui) = weak_inner.upgrade() {
                        save_window_placement(&ui, &cfg_inner);
                    }
                    worker_inner.send(WorkerCommand::Shutdown);
                    let _ = slint::quit_event_loop();
                } else if target_id == id_aot {
                    let mut guard = cfg_inner.lock().unwrap();
                    guard.always_on_top = !guard.always_on_top;
                    let enabled = guard.always_on_top;
                    let _ = guard.save();
                    AOT_MENU_ITEM.with(|slot| {
                        if let Some(item) = slot.borrow().as_ref() {
                            item.set_checked(enabled);
                        }
                    });
                    if let Some(ui) = weak_inner.upgrade() {
                        ui.set_pin_on_top(enabled);
                        win32_style::set_always_on_top(ui.window(), enabled);
                    }
                } else if target_id == id_restore_tm {
                    let mut guard = cfg_inner.lock().unwrap();
                    if integration::is_elevated() {
                        let res = integration::disable_ifeo_override(&mut guard);
                        if let Some(ui) = weak_inner.upgrade() {
                            let hk_active = hk_inner.lock().unwrap().is_some();
                            sync_integration_state(&ui, &guard, hk_active);
                            match res {
                                Ok(()) => {
                                    set_settings_status(
                                        &ui,
                                        "Restored default Windows Task Manager.",
                                        false,
                                    );
                                }
                                Err(msg) => {
                                    set_settings_status(&ui, msg, true);
                                }
                            }
                        }
                    } else {
                        let _ = integration::relaunch_elevated(&["--restore-taskmgr"]);
                    }
                } else if let Some(ui) = weak_inner.upgrade() {
                    let guard = cfg_inner.lock().unwrap();
                    if target_id == id_open {
                        show_window(&ui, &guard, &worker_inner, None);
                    } else if target_id == id_processes {
                        show_window(&ui, &guard, &worker_inner, Some(ActiveTab::Processes));
                    } else if target_id == id_performance {
                        show_window(
                            &ui,
                            &guard,
                            &worker_inner,
                            Some(ActiveTab::Performance),
                        );
                    }
                }
            });
        })));
    }

    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        let cfg_c = Arc::clone(&cfg);
        primary.start_listener(move |cmd| {
            let weak_inner = weak.clone();
            let worker_inner = Arc::clone(&worker_c);
            let cfg_inner = Arc::clone(&cfg_c);
            let _ = slint::invoke_from_event_loop(move || match cmd {
                IpcCommand::Show(tab) => {
                    if let Some(ui) = weak_inner.upgrade() {
                        let guard = cfg_inner.lock().unwrap();
                        show_window(&ui, &guard, &worker_inner, tab);
                    }
                }
                IpcCommand::Quit => {
                    if let Some(ui) = weak_inner.upgrade() {
                        save_window_placement(&ui, &cfg_inner);
                    }
                    worker_inner.send(WorkerCommand::Shutdown);
                    let _ = slint::quit_event_loop();
                }
                IpcCommand::ShutdownListener => {}
            });
        });
    }

    // Filter/sort/group/expanded state for Processes
    let filter_state = Arc::new(Mutex::new((
        String::new(),
        Some(ProcessSortColumn::Cpu),
        true,
        initial_cfg.group_processes_by_app,
        std::collections::HashSet::<String>::new(),
    )));
    let affinity_state: Arc<Mutex<(u64, usize)>> = Arc::new(Mutex::new((0, 0)));

    // Cached lists + filter/sort states for Startup Apps and Services
    let startup_cache: Arc<Mutex<Vec<StartupEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let startup_filter: Arc<Mutex<(String, StartupFilter, Option<StartupSortColumn>, bool)>> =
        Arc::new(Mutex::new((String::new(), StartupFilter::All, None, false)));
    let service_cache: Arc<Mutex<Vec<ServiceEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let service_filter: Arc<Mutex<(String, ServiceFilter, Option<ServiceSortColumn>, bool)>> =
        Arc::new(Mutex::new((String::new(), ServiceFilter::All, None, false)));

    let apply_startup_filter = {
        let weak = ui.as_weak();
        let cache = Arc::clone(&startup_cache);
        let filter = Arc::clone(&startup_filter);
        move || {
            let entries = cache.lock().unwrap().clone();
            let (q, sf, sc, sd) = filter.lock().unwrap().clone();
            let filtered = startup::filter_and_sort_startup(&entries, &q, sf, sc, sd);
            if let Some(ui) = weak.upgrade() {
                let mapped: Vec<StartupRowData> = filtered
                    .into_iter()
                    .map(|(orig_idx, e)| {
                        let icon_key = e.exe_path.to_ascii_lowercase();
                        let (icon, has_icon) = resolve_ui_icon(&icon_key, e.icon.as_deref());
                        StartupRowData {
                            index: orig_idx as i32,
                            name: e.name.into(),
                            publisher: e.publisher.into(),
                            command: e.command.into(),
                            exe_path: e.exe_path.into(),
                            source_label: e.source_label.into(),
                            enabled: e.enabled,
                            requires_admin: e.requires_admin,
                            icon,
                            has_icon,
                        }
                    })
                    .collect();
                ui.set_startup_total_count(entries.len() as i32);
                sync_model_rc(&ui.get_startup_rows(), mapped);
            }
        }
    };

    let reload_startup = {
        let weak = ui.as_weak();
        let cache = Arc::clone(&startup_cache);
        let filter = Arc::clone(&startup_filter);
        move || {
            let weak_in = weak.clone();
            let cache_in = Arc::clone(&cache);
            let filter_in = Arc::clone(&filter);
            std::thread::spawn(move || {
                let _com_sta = crate::platform::icons::ComStaGuard::new();
                let entries = startup::list_startup_entries();
                let total = entries.len();
                *cache_in.lock().unwrap() = entries.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_in.upgrade() {
                        let (q, sf, sc, sd) = filter_in.lock().unwrap().clone();
                        let filtered = startup::filter_and_sort_startup(&entries, &q, sf, sc, sd);
                        let mapped: Vec<StartupRowData> = filtered
                            .into_iter()
                            .map(|(orig_idx, e)| {
                                let icon_key = e.exe_path.to_ascii_lowercase();
                                let (icon, has_icon) =
                                    resolve_ui_icon(&icon_key, e.icon.as_deref());
                                StartupRowData {
                                    index: orig_idx as i32,
                                    name: e.name.into(),
                                    publisher: e.publisher.into(),
                                    command: e.command.into(),
                                    exe_path: e.exe_path.into(),
                                    source_label: e.source_label.into(),
                                    enabled: e.enabled,
                                    requires_admin: e.requires_admin,
                                    icon,
                                    has_icon,
                                }
                            })
                            .collect();
                        ui.set_startup_total_count(total as i32);
                        sync_model_rc(&ui.get_startup_rows(), mapped);
                    }
                });
            });
        }
    };

    let apply_services_filter = {
        let weak = ui.as_weak();
        let cache = Arc::clone(&service_cache);
        let filter = Arc::clone(&service_filter);
        move || {
            let rows = cache.lock().unwrap().clone();
            let (q, sf, sc, sd) = filter.lock().unwrap().clone();
            let filtered = services::filter_and_sort_services(&rows, &q, sf, sc, sd);
            if let Some(ui) = weak.upgrade() {
                let mapped: Vec<ServiceRowData> = filtered
                    .into_iter()
                    .map(|s| ServiceRowData {
                        name: s.name.into(),
                        display_name: s.display_name.into(),
                        status: s.status.into(),
                        startup_type: s.startup_type.into(),
                        pid_text: if s.pid > 0 {
                            s.pid.to_string().into()
                        } else {
                            "—".into()
                        },
                        is_running: s.is_running,
                    })
                    .collect();
                ui.set_service_total_count(rows.len() as i32);
                sync_model_rc(&ui.get_service_rows(), mapped);
            }
        }
    };

    let reload_services = {
        let weak = ui.as_weak();
        let cache = Arc::clone(&service_cache);
        let filter = Arc::clone(&service_filter);
        move || {
            let weak_in = weak.clone();
            let cache_in = Arc::clone(&cache);
            let filter_in = Arc::clone(&filter);
            std::thread::spawn(move || {
                let res = services::list_services();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_in.upgrade() {
                        match res {
                            Ok(rows) => {
                                let total = rows.len();
                                let (q, sf, sc, sd) = filter_in.lock().unwrap().clone();
                                let filtered =
                                    services::filter_and_sort_services(&rows, &q, sf, sc, sd);
                                *cache_in.lock().unwrap() = rows;
                                let mapped: Vec<ServiceRowData> = filtered
                                    .into_iter()
                                    .map(|s| ServiceRowData {
                                        name: s.name.into(),
                                        display_name: s.display_name.into(),
                                        status: s.status.into(),
                                        startup_type: s.startup_type.into(),
                                        pid_text: if s.pid > 0 {
                                            s.pid.to_string().into()
                                        } else {
                                            "—".into()
                                        },
                                        is_running: s.is_running,
                                    })
                                    .collect();
                                ui.set_service_total_count(total as i32);
                                sync_model_rc(&ui.get_service_rows(), mapped);
                            }
                            Err(msg) => {
                                set_service_status(&ui, msg, true);
                            }
                        }
                    }
                });
            });
        }
    };

    if !start_minimized {
        if initial_tab == ActiveTab::Startup {
            reload_startup();
        } else if initial_tab == ActiveTab::Services {
            reload_services();
        }
    }

    // Navigation callbacks
    {
        let worker_c = Arc::clone(&worker);
        let rs = reload_startup.clone();
        let rsv = reload_services.clone();
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        ui.on_tab_changed(move |idx| {
            let tab = ActiveTab::from_index(idx);
            worker_c.send(WorkerCommand::SetActiveTab(tab));
            match tab {
                ActiveTab::Processes | ActiveTab::Performance => {
                    worker_c.send(WorkerCommand::RefreshOnce);
                }
                ActiveTab::Startup => rs(),
                ActiveTab::Services => rsv(),
                ActiveTab::Settings => {
                    if let Some(ui) = weak.upgrade() {
                        let hk_active = hk_c.lock().unwrap().is_some();
                        sync_integration_state(&ui, &cfg_c.lock().unwrap(), hk_active);
                    }
                }
            }
        });
    }

    // Performance chart viewport resize callback (keeps graphs 100% edge-to-edge)
    {
        let weak = ui.as_weak();
        let last_perf_c = Arc::clone(&last_perf);
        let chart_size_c = Arc::clone(&chart_size);
        ui.on_perf_chart_resized(move |w, h| {
            let cw = w.clamp(60.0, 4096.0);
            let ch = h.clamp(60.0, 2160.0);
            let changed = {
                let mut sz = chart_size_c.lock().unwrap();
                if (sz.0 - cw).abs() >= 2.0 || (sz.1 - ch).abs() >= 2.0 {
                    *sz = (cw, ch);
                    true
                } else {
                    false
                }
            };
            if changed {
                if let Some(perf) = last_perf_c.lock().unwrap().as_ref() {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_perf_data(perf_snapshot_to_slint(perf, cw, ch));
                    }
                }
            }
        });
    }

    // Performance chart hover tooltip query (zero work when not hovering)
    {
        let last_perf_c = Arc::clone(&last_perf);
        let cfg_c = Arc::clone(&cfg);
        ui.on_perf_query_hover(move |dev, norm_x| {
            let guard = last_perf_c.lock().unwrap();
            let Some(perf) = guard.as_ref() else {
                return "".into();
            };
            let samples: &[f32] = match dev {
                0 => &perf.cpu_samples,
                1 => &perf.mem_samples,
                2 => &perf.gpu0_samples,
                3 => &perf.gpu1_samples,
                4 => &perf.disk_samples,
                5 => &perf.net_raw_mbps_samples,
                _ => return "".into(),
            };
            if samples.is_empty() {
                return "".into();
            }
            let max_idx = samples.len() - 1;
            let idx = ((norm_x.clamp(0.0, 1.0) * max_idx as f32).round() as usize).min(max_idx);
            let interval_s = (cfg_c.lock().unwrap().refresh_interval_ms as f32) / 1000.0;
            let ago_s = ((max_idx - idx) as f32 * interval_s).round() as u32;
            let time_str = if ago_s == 0 {
                "Now".to_string()
            } else {
                format!("{ago_s}s ago")
            };
            let val = samples[idx];
            if dev == 5 {
                if val >= 1000.0 {
                    format!("{time_str}  •  {:.2} Gbps", val / 1000.0).into()
                } else {
                    format!("{time_str}  •  {val:.1} Mbps").into()
                }
            } else {
                format!("{time_str}  •  {val:.1}%").into()
            }
        });
    }

    {
        let cfg_c = Arc::clone(&cfg);
        ui.on_nav_collapsed_changed(move |collapsed| {
            let mut guard = cfg_c.lock().unwrap();
            guard.nav_collapsed = collapsed;
            let _ = guard.save();
        });
    }

    // Processes callbacks
    {
        let worker_c = Arc::clone(&worker);
        let fs_c = Arc::clone(&filter_state);
        ui.on_process_search_changed(move |q| {
            let mut st = fs_c.lock().unwrap();
            st.0 = q.to_string();
            worker_c.send(WorkerCommand::SetProcessFilter {
                query: st.0.clone(),
                sort_col: st.1,
                sort_desc: st.2,
                group_apps: st.3,
                expanded_groups: st.4.clone(),
            });
        });
    }
    {
        let worker_c = Arc::clone(&worker);
        let fs_c = Arc::clone(&filter_state);
        ui.on_process_sort_changed(move |col, dir| {
            let mut st = fs_c.lock().unwrap();
            st.1 = if dir == 0 || col < 0 {
                None
            } else {
                Some(ProcessSortColumn::from_index(col))
            };
            st.2 = dir == 2;
            worker_c.send(WorkerCommand::SetProcessFilter {
                query: st.0.clone(),
                sort_col: st.1,
                sort_desc: st.2,
                group_apps: st.3,
                expanded_groups: st.4.clone(),
            });
        });
    }
    {
        let worker_c = Arc::clone(&worker);
        let fs_c = Arc::clone(&filter_state);
        let cfg_c = Arc::clone(&cfg);
        ui.on_process_group_changed(move |grouped| {
            {
                let mut guard = cfg_c.lock().unwrap();
                guard.group_processes_by_app = grouped;
                let _ = guard.save();
            }
            let mut st = fs_c.lock().unwrap();
            st.3 = grouped;
            worker_c.send(WorkerCommand::SetProcessFilter {
                query: st.0.clone(),
                sort_col: st.1,
                sort_desc: st.2,
                group_apps: st.3,
                expanded_groups: st.4.clone(),
            });
        });
    }
    {
        let worker_c = Arc::clone(&worker);
        let fs_c = Arc::clone(&filter_state);
        ui.on_process_toggle_group_expand(move |name| {
            let key = name.to_string().to_ascii_lowercase();
            let mut st = fs_c.lock().unwrap();
            if !st.4.remove(&key) {
                st.4.insert(key);
            }
            worker_c.send(WorkerCommand::SetProcessFilter {
                query: st.0.clone(),
                sort_col: st.1,
                sort_desc: st.2,
                group_apps: st.3,
                expanded_groups: st.4.clone(),
            });
        });
    }
    {
        let worker_c = Arc::clone(&worker);
        ui.on_process_pause_changed(move |paused| {
            worker_c.send(WorkerCommand::SetPaused(paused));
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let worker_c = Arc::clone(&worker);
        ui.on_process_pick_window(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if ui.get_process_picking_window() {
                return;
            }
            ui.set_process_picking_window(true);
            set_process_status(
                &ui,
                "Click any window on screen to select its process (Esc to cancel)...",
                false,
            );
            let own_pid = std::process::id();
            let weak_in = weak.clone();
            let cfg_in = Arc::clone(&cfg_c);
            let worker_in = Arc::clone(&worker_c);
            std::thread::spawn(move || {
                let res = processes::pick_window_pid(own_pid);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_in.upgrade() {
                        ui.set_process_picking_window(false);
                        let guard = cfg_in.lock().unwrap();
                        win32_style::restore_and_focus(
                            ui.window(),
                            guard.always_on_top,
                            guard.window_maximized,
                        );
                        drop(guard);
                        match res {
                            Ok(pid) => {
                                let model = ui.get_process_rows();
                                let mut found_idx: Option<i32> = None;
                                for i in 0..model.row_count() {
                                    if let Some(row) = model.row_data(i) {
                                        if row.pid == pid as i32 {
                                            found_idx = Some(i as i32);
                                            break;
                                        }
                                    }
                                }
                                if let Some(idx) = found_idx {
                                    ui.invoke_select_process_row(idx);
                                    set_process_status(
                                        &ui,
                                        format!("Selected window owner (PID {pid})."),
                                        false,
                                    );
                                } else {
                                    set_process_status(
                                        &ui,
                                        format!(
                                            "Picked PID {pid}. Clear filters or switch to Flat view to inspect it."
                                        ),
                                        false,
                                    );
                                    worker_in.send(WorkerCommand::RefreshOnce);
                                }
                            }
                            Err(msg) => {
                                set_process_status(&ui, msg, false);
                            }
                        }
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_end_task(move |pid| {
            let res = processes::terminate_process(pid as u32);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_process_status(&ui, format!("Ended process (PID {pid})."), false);
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_end_tree(move |pid| {
            let res = processes::terminate_process_tree(pid as u32);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(count) => {
                        set_process_status(
                            &ui,
                            format!("Ended process tree ({count} process(es))."),
                            false,
                        );
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_end_group(move |name| {
            let name_s = name.to_string();
            let res = processes::terminate_process_group(&name_s);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(count) => {
                        set_process_status(
                            &ui,
                            format!("Ended {count} process(es) in '{name_s}'."),
                            false,
                        );
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_restart_only_blocked(move |_name| {
            if let Some(ui) = weak.upgrade() {
                set_process_status(
                    &ui,
                    "Windows Explorer cannot be ended. Click Restart to restart it.",
                    false,
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_restart(move |pid, name, path| {
            let name_s = name.to_string();
            let path_s = path.to_string();
            let target_pid = if pid > 0 { pid as u32 } else { 0 };
            let weak_in = weak.clone();
            let worker_in = Arc::clone(&worker_c);
            std::thread::spawn(move || {
                let res = processes::restart_process(target_pid, &name_s, &path_s);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_in.upgrade() {
                        match res {
                            Ok(msg) => {
                                set_process_status(&ui, msg, false);
                                worker_in.send(WorkerCommand::RefreshOnce);
                            }
                            Err(msg) => {
                                set_process_status(&ui, msg, true);
                            }
                        }
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_toggle_efficiency_mode(move |pid, enable| {
            let res = processes::set_efficiency_mode(pid as u32, enable);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_process_status(
                            &ui,
                            format!(
                                "{} Efficiency mode for PID {pid}.",
                                if enable { "Enabled" } else { "Disabled" }
                            ),
                            false,
                        );
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_set_priority(move |pid, idx| {
            let prio = ProcessPriority::from_index(idx);
            let res = processes::set_process_priority(pid as u32, prio);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_process_status(
                            &ui,
                            format!("Set priority of PID {pid} to {}.", prio.label()),
                            false,
                        );
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    ui.on_process_query_priority(|pid| {
        if pid <= 4 {
            return -1;
        }
        processes::get_process_priority(pid as u32)
            .map(|p| p.as_index())
            .unwrap_or(-1)
    });
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_toggle_suspend(move |pid, suspend| {
            let res = processes::set_process_suspended(pid as u32, suspend);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_process_status(
                            &ui,
                            format!(
                                "{} PID {pid}.",
                                if suspend { "Suspended" } else { "Resumed" }
                            ),
                            false,
                        );
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let aff_c = Arc::clone(&affinity_state);
        ui.on_process_open_affinity(move |pid, name| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            match processes::get_process_affinity(pid as u32) {
                Ok((proc_mask, sys_mask)) => {
                    let core_count = (64 - sys_mask.leading_zeros() as usize).clamp(1, 64);
                    let mut cores = Vec::with_capacity(core_count);
                    for i in 0..core_count {
                        cores.push(((proc_mask >> i) & 1) != 0);
                    }
                    *aff_c.lock().unwrap() = (sys_mask, core_count);
                    ui.set_process_affinity_pid(pid);
                    ui.set_process_affinity_name(name);
                    ui.set_process_affinity_cores(ModelRc::new(VecModel::from(cores)));
                    ui.set_process_affinity_open(true);
                }
                Err(msg) => {
                    set_process_status(&ui, msg, true);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_toggle_affinity_core(move |core_idx| {
            if let Some(ui) = weak.upgrade() {
                let model = ui.get_process_affinity_cores();
                let idx = core_idx as usize;
                if let Some(cur) = model.row_data(idx) {
                    model.set_row_data(idx, !cur);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let aff_c = Arc::clone(&affinity_state);
        ui.on_process_select_all_affinity_cores(move || {
            if let Some(ui) = weak.upgrade() {
                let (sys_mask, core_count) = *aff_c.lock().unwrap();
                let model = ui.get_process_affinity_cores();
                for i in 0..core_count.min(model.row_count()) {
                    model.set_row_data(i, ((sys_mask >> i) & 1) != 0);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_apply_affinity(move |pid| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let model = ui.get_process_affinity_cores();
            let mut mask = 0u64;
            for i in 0..model.row_count().min(64) {
                if model.row_data(i).unwrap_or(false) {
                    mask |= 1u64 << i;
                }
            }
            match processes::set_process_affinity(pid as u32, mask) {
                Ok(()) => {
                    set_process_status(
                        &ui,
                        format!("Updated CPU affinity for PID {pid} ({} core(s)).", mask.count_ones()),
                        false,
                    );
                }
                Err(msg) => {
                    set_process_status(&ui, msg, true);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_copy_cmdline(move |pid| {
            if let Some(ui) = weak.upgrade() {
                match processes::get_process_command_line(pid as u32) {
                    Ok(cmd) => match copy_to_clipboard(&cmd) {
                        Ok(()) => set_process_status(&ui, format!("Copied command line: {cmd}"), false),
                        Err(msg) => set_process_status(&ui, msg, true),
                    },
                    Err(msg) => set_process_status(&ui, msg, true),
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_search_online(move |name| {
            if let Err(msg) = processes::search_process_online(name.as_str()) {
                if let Some(ui) = weak.upgrade() {
                    set_process_status(&ui, msg, true);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_copy_text(move |txt, label| {
            let res = copy_to_clipboard(txt.as_str());
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_process_status(&ui, format!("{label}: {txt}"), false);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_process_open_location(move |path| {
            if let Err(msg) = processes::open_file_location(path.as_str()) {
                if let Some(ui) = weak.upgrade() {
                    set_process_status(&ui, msg, true);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        ui.on_process_run_task(move |cmd, elevated| {
            let res = processes::run_new_task(cmd.as_str(), elevated);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_process_status(&ui, format!("Launched '{cmd}'."), false);
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    Err(msg) => {
                        set_process_status(&ui, msg, true);
                    }
                }
            }
        });
    }

    // Startup Apps callbacks
    {
        let filter = Arc::clone(&startup_filter);
        let asf = apply_startup_filter.clone();
        ui.on_startup_search_changed(move |q| {
            filter.lock().unwrap().0 = q.to_string();
            asf();
        });
    }
    {
        let filter = Arc::clone(&startup_filter);
        let asf = apply_startup_filter.clone();
        ui.on_startup_state_filter_changed(move |idx| {
            filter.lock().unwrap().1 = StartupFilter::from_index(idx);
            asf();
        });
    }
    {
        let filter = Arc::clone(&startup_filter);
        let asf = apply_startup_filter.clone();
        ui.on_startup_sort_changed(move |col, dir| {
            let mut st = filter.lock().unwrap();
            st.2 = if dir == 0 || col < 0 {
                None
            } else {
                StartupSortColumn::from_index(col)
            };
            st.3 = dir == 2;
            drop(st);
            asf();
        });
    }
    {
        let rs = reload_startup.clone();
        ui.on_startup_refresh(move || rs());
    }
    {
        let weak = ui.as_weak();
        let cache = Arc::clone(&startup_cache);
        let rs = reload_startup.clone();
        ui.on_startup_toggle(move |idx, enabled| {
            let target = cache.lock().unwrap().get(idx as usize).cloned();
            let Some(entry) = target else {
                return;
            };
            let res = startup::set_startup_enabled(
                entry.scope,
                &entry.name,
                &entry.task_path,
                enabled,
            );
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_startup_status(
                            &ui,
                            format!(
                                "{} '{}'.",
                                if enabled { "Enabled" } else { "Disabled" },
                                entry.name
                            ),
                            false,
                        );
                    }
                    Err(msg) => {
                        set_startup_status(&ui, msg, true);
                    }
                }
                rs();
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_startup_open_location(move |path| {
            if let Err(msg) = processes::open_file_location(path.as_str()) {
                if let Some(ui) = weak.upgrade() {
                    set_startup_status(&ui, msg, true);
                }
            }
        });
    }

    // Services callbacks
    {
        let filter = Arc::clone(&service_filter);
        let af = apply_services_filter.clone();
        ui.on_services_search_changed(move |q| {
            filter.lock().unwrap().0 = q.to_string();
            af();
        });
    }
    {
        let filter = Arc::clone(&service_filter);
        let af = apply_services_filter.clone();
        ui.on_services_state_filter_changed(move |idx| {
            filter.lock().unwrap().1 = ServiceFilter::from_index(idx);
            af();
        });
    }
    {
        let filter = Arc::clone(&service_filter);
        let af = apply_services_filter.clone();
        ui.on_services_sort_changed(move |col, dir| {
            let mut st = filter.lock().unwrap();
            st.2 = if dir == 0 || col < 0 {
                None
            } else {
                ServiceSortColumn::from_index(col)
            };
            st.3 = dir == 2;
            drop(st);
            af();
        });
    }
    {
        let rsv = reload_services.clone();
        ui.on_services_refresh(move || rsv());
    }
    {
        let weak = ui.as_weak();
        let cache = Arc::clone(&service_cache);
        let filter = Arc::clone(&service_filter);
        ui.on_service_action(move |name, action_idx| {
            let action = match action_idx {
                0 => ServiceAction::Start,
                1 => ServiceAction::Stop,
                _ => ServiceAction::Restart,
            };
            let name_s = name.to_string();
            let weak_in = weak.clone();
            let cache_in = Arc::clone(&cache);
            let filter_in = Arc::clone(&filter);
            std::thread::spawn(move || {
                let res = services::perform_service_action(&name_s, action);
                let refreshed = services::list_services();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_in.upgrade() {
                        match res {
                            Ok(()) => {
                                let verb = match action {
                                    ServiceAction::Start => "Started",
                                    ServiceAction::Stop => "Stopped",
                                    ServiceAction::Restart => "Restarted",
                                };
                                set_service_status(&ui, format!("{verb} '{name_s}'."), false);
                            }
                            Err(msg) => {
                                set_service_status(&ui, msg, true);
                            }
                        }
                        if let Ok(rows) = refreshed {
                            let total = rows.len();
                            let (q, sf, sc, sd) = filter_in.lock().unwrap().clone();
                            let filtered =
                                services::filter_and_sort_services(&rows, &q, sf, sc, sd);
                            *cache_in.lock().unwrap() = rows;
                            let mapped: Vec<ServiceRowData> = filtered
                                .into_iter()
                                .map(|s| ServiceRowData {
                                    name: s.name.into(),
                                    display_name: s.display_name.into(),
                                    status: s.status.into(),
                                    startup_type: s.startup_type.into(),
                                    pid_text: if s.pid > 0 {
                                        s.pid.to_string().into()
                                    } else {
                                        "—".into()
                                    },
                                    is_running: s.is_running,
                                })
                                .collect();
                            ui.set_service_total_count(total as i32);
                            sync_model_rc(&ui.get_service_rows(), mapped);
                        }
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        let rsv = reload_services.clone();
        ui.on_service_set_startup(move |name, st_idx| {
            let Some(startup_type) = ServiceStartupType::from_index(st_idx) else {
                return;
            };
            let name_s = name.to_string();
            let weak_in = weak.clone();
            let rsv_in = rsv.clone();
            std::thread::spawn(move || {
                let res = services::set_service_startup_type(&name_s, startup_type);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_in.upgrade() {
                        match res {
                            Ok(()) => {
                                set_service_status(
                                    &ui,
                                    format!(
                                        "Set '{name_s}' startup type to {}.",
                                        startup_type.label()
                                    ),
                                    false,
                                );
                                rsv_in();
                            }
                            Err(msg) => {
                                set_service_status(&ui, msg, true);
                            }
                        }
                    }
                });
            });
        });
    }

    // Settings & Theme callbacks
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_toggle_mica(move |enabled| {
            let mut guard = cfg_c.lock().unwrap();
            guard.use_mica = enabled;
            let _ = guard.save();
            if let Some(ui) = weak.upgrade() {
                sync_theme_and_dwm(&ui, &guard);
            }
        });
    }
    {
        let cfg_c = Arc::clone(&cfg);
        ui.on_toggle_close_to_tray(move |enabled| {
            let mut guard = cfg_c.lock().unwrap();
            guard.close_to_tray = enabled;
            let _ = guard.save();
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_toggle_always_on_top(move |enabled| {
            let mut guard = cfg_c.lock().unwrap();
            guard.always_on_top = enabled;
            let _ = guard.save();
            AOT_MENU_ITEM.with(|slot| {
                if let Some(item) = slot.borrow().as_ref() {
                    item.set_checked(enabled);
                }
            });
            if let Some(ui) = weak.upgrade() {
                win32_style::set_always_on_top(ui.window(), enabled);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_cycle_theme(move || {
            let mut guard = cfg_c.lock().unwrap();
            guard.theme = next_theme_mode(guard.theme);
            let _ = guard.save();
            if let Some(ui) = weak.upgrade() {
                sync_theme_and_dwm(&ui, &guard);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_preset_selected(move |idx| {
            let mut guard = cfg_c.lock().unwrap();
            guard.theme_preset = ThemePreset::from_index(idx);
            let _ = guard.save();
            if let Some(ui) = weak.upgrade() {
                sync_theme_and_dwm(&ui, &guard);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_custom_color_changed(move |h, s, l| {
            let mut guard = cfg_c.lock().unwrap();
            guard.theme_preset = ThemePreset::Custom;
            guard.custom_hue = h;
            guard.custom_sat = s;
            guard.custom_light = l;
            let _ = guard.save();
            if let Some(ui) = weak.upgrade() {
                sync_theme_and_dwm(&ui, &guard);
            }
        });
    }
    {
        let cfg_c = Arc::clone(&cfg);
        let worker_c = Arc::clone(&worker);
        ui.on_refresh_changed(move |ms| {
            let clamped = (ms.max(500) as u64).min(5000);
            let mut guard = cfg_c.lock().unwrap();
            guard.refresh_interval_ms = clamped;
            let _ = guard.save();
            worker_c.send(WorkerCommand::SetInterval(Duration::from_millis(clamped)));
        });
    }

    // Windows Integration callbacks
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_toggle_start_minimized(move |enabled| {
            let mut guard = cfg_c.lock().unwrap();
            guard.start_minimized = enabled;
            let _ = guard.save();
            if let Some(ui) = weak.upgrade() {
                set_settings_status(
                    &ui,
                    if enabled {
                        "RustManager will start minimized in the system tray."
                    } else {
                        "RustManager will show its window on manual launch (logon task still starts in tray)."
                    },
                    false,
                );
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        let make_trigger = make_hotkey_trigger.clone();
        ui.on_toggle_ctrl_shift_esc_hook(move |enabled| {
            let mut guard = cfg_c.lock().unwrap();
            guard.ctrl_shift_esc_hook = enabled;
            let _ = guard.save();

            let mut msg: String;
            let mut is_err = false;

            if enabled {
                let already_active = hk_c.lock().unwrap().is_some();
                if !already_active {
                    match HotkeyHook::start(make_trigger()) {
                        Ok(hook) => {
                            *hk_c.lock().unwrap() = Some(hook);
                            msg = "Ctrl+Shift+Esc shortcut hook active. Manual Task Manager launches stay unaffected.".into();
                        }
                        Err(e) => {
                            is_err = true;
                            msg = e;
                        }
                    }
                } else {
                    msg = "Ctrl+Shift+Esc shortcut hook is already active.".into();
                }

                // Clean up any legacy RustManager IFEO override automatically if running elevated
                // so Start Menu / Search immediately opens real Windows Task Manager.
                if !is_err
                    && matches!(integration::get_ifeo_status(), IfeoStatus::RustManager(_))
                {
                    if integration::is_elevated() {
                        match integration::disable_ifeo_override(&mut guard) {
                            Ok(()) => {
                                msg = "Ctrl+Shift+Esc hook active and legacy IFEO override removed — Start Menu now opens Windows Task Manager.".into();
                            }
                            Err(e) => {
                                is_err = true;
                                msg = format!("Hook active, but failed to clear legacy IFEO override: {e}");
                            }
                        }
                    } else {
                        msg = "Ctrl+Shift+Esc hook active. Run elevated and click 'Restore Windows Task Manager' to clear the old IFEO override.".into();
                    }
                }
            } else {
                if let Some(mut hook) = hk_c.lock().unwrap().take() {
                    hook.stop();
                }
                msg = "Ctrl+Shift+Esc shortcut hook disabled (Windows Task Manager handles Ctrl+Shift+Esc).".into();
            }

            if let Some(ui) = weak.upgrade() {
                let hk_active = hk_c.lock().unwrap().is_some();
                sync_integration_state(&ui, &guard, hk_active);
                set_settings_status(&ui, msg, is_err);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.on_toggle_run_as_admin(move |enabled| {
            let mut guard = cfg_c.lock().unwrap();
            guard.run_as_admin = enabled;
            let _ = guard.save();
            if let Some(ui) = weak.upgrade() {
                if enabled && !integration::is_elevated() {
                    set_settings_status(
                        &ui,
                        "Enabled. Next launch will request Administrator rights.",
                        false,
                    );
                } else {
                    set_settings_status(
                        &ui,
                        if enabled {
                            "Always run as Administrator enabled."
                        } else {
                            "Always run as Administrator disabled."
                        },
                        false,
                    );
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        ui.on_toggle_startup_task(move |enabled| {
            let priv_level = cfg_c.lock().unwrap().startup_privilege;
            let res = integration::set_startup_task(enabled, priv_level, None);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_settings_status(
                            &ui,
                            if enabled {
                                "Scheduled logon startup task created (starts minimized in tray)."
                            } else {
                                "Scheduled logon startup task removed."
                            },
                            false,
                        );
                    }
                    Err(msg) => {
                        set_settings_status(&ui, msg, true);
                    }
                }
                let hk_active = hk_c.lock().unwrap().is_some();
                sync_integration_state(&ui, &cfg_c.lock().unwrap(), hk_active);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        ui.on_set_startup_privilege(move |elevated| {
            let level = if elevated {
                StartupPrivilege::Elevated
            } else {
                StartupPrivilege::Standard
            };
            {
                let mut guard = cfg_c.lock().unwrap();
                guard.startup_privilege = level;
                let _ = guard.save();
            }
            if integration::is_startup_task_enabled() {
                let res = integration::set_startup_task(true, level, None);
                if let Some(ui) = weak.upgrade() {
                    match res {
                        Ok(()) => {
                            set_settings_status(
                                &ui,
                                format!(
                                    "Updated logon task privilege to {}.",
                                    if elevated { "Elevated" } else { "Standard" }
                                ),
                                false,
                            );
                        }
                        Err(msg) => {
                            set_settings_status(&ui, msg, true);
                        }
                    }
                    let hk_active = hk_c.lock().unwrap().is_some();
                    sync_integration_state(&ui, &cfg_c.lock().unwrap(), hk_active);
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        ui.on_install_program_files(move || {
            let res = integration::install_to_program_files();
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(path) => {
                        set_settings_status(
                            &ui,
                            format!("Installed to {} and added Start Menu shortcut.", path.display()),
                            false,
                        );
                    }
                    Err(msg) => {
                        set_settings_status(&ui, msg, true);
                    }
                }
                let hk_active = hk_c.lock().unwrap().is_some();
                sync_integration_state(&ui, &cfg_c.lock().unwrap(), hk_active);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_create_desktop_shortcut(move || {
            let res = integration::create_desktop_shortcut();
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(path) => {
                        set_settings_status(
                            &ui,
                            format!("Created Desktop shortcut at {}.", path.display()),
                            false,
                        );
                    }
                    Err(msg) => {
                        set_settings_status(&ui, msg, true);
                    }
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let hk_c = Arc::clone(&hotkey_slot);
        ui.on_restore_taskmgr(move || {
            let mut guard = cfg_c.lock().unwrap();
            let res = integration::disable_ifeo_override(&mut guard);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_settings_status(
                            &ui,
                            "Windows Task Manager restored (Start Menu now opens real Task Manager).",
                            false,
                        );
                    }
                    Err(msg) => {
                        set_settings_status(&ui, msg, true);
                    }
                }
                let hk_active = hk_c.lock().unwrap().is_some();
                sync_integration_state(&ui, &guard, hk_active);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_copy_revert_cmd(move || {
            let res = copy_to_clipboard(integration::MANUAL_REVERT_COMMAND);
            if let Some(ui) = weak.upgrade() {
                match res {
                    Ok(()) => {
                        set_settings_status(&ui, "Copied manual revert command.", false);
                    }
                    Err(msg) => {
                        set_settings_status(&ui, msg, true);
                    }
                }
            }
        });
    }

    // Global F5 force-refresh across all tabs
    {
        let weak = ui.as_weak();
        let worker_c = Arc::clone(&worker);
        let rs = reload_startup.clone();
        let rsv = reload_services.clone();
        ui.on_force_refresh(move || {
            if let Some(ui) = weak.upgrade() {
                match ActiveTab::from_index(ui.get_active_tab()) {
                    ActiveTab::Processes | ActiveTab::Performance => {
                        worker_c.send(WorkerCommand::RefreshOnce);
                    }
                    ActiveTab::Startup => rs(),
                    ActiveTab::Services => rsv(),
                    ActiveTab::Settings => {}
                }
            }
        });
    }

    // Live OS Light/Dark/Accent sync when Windows theme changes or window regains focus
    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        ui.window().on_winit_window_event(move |_win, event| {
            if matches!(event, WindowEvent::ThemeChanged(_) | WindowEvent::Focused(true)) {
                if let Some(ui) = weak.upgrade() {
                    let guard = cfg_c.lock().unwrap();
                    let _ = sync_theme_and_dwm(&ui, &guard);
                }
            }
            EventResult::Propagate
        });
    }

    {
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let worker_c = Arc::clone(&worker);
        ui.window().on_close_requested(move || {
            if cfg_c.lock().unwrap().close_to_tray {
                if let Some(ui) = weak.upgrade() {
                    hide_window(&ui, &cfg_c, &worker_c);
                }
                CloseRequestResponse::KeepWindowShown
            } else {
                if let Some(ui) = weak.upgrade() {
                    save_window_placement(&ui, &cfg_c);
                }
                worker_c.send(WorkerCommand::Shutdown);
                let _ = slint::quit_event_loop();
                CloseRequestResponse::HideWindow
            }
        });
    }

    if !start_minimized {
        ui.show()?;
        let weak = ui.as_weak();
        let cfg_c = Arc::clone(&cfg);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                let guard = cfg_c.lock().unwrap();
                sync_theme_and_dwm(&ui, &guard);
                if start_maximized {
                    win32_style::maximize_window(ui.window());
                }
            }
        });
    } else {
        win32_style::trim_working_set();
    }

    diag("event_loop_enter");
    slint::run_event_loop_until_quit()?;

    let _ = cfg.lock().unwrap().save();
    if let Some(mut hook) = hotkey_slot.lock().unwrap().take() {
        hook.stop();
    }
    primary.shutdown();
    worker.send(WorkerCommand::Shutdown);
    STATUS_TIMER_PROCESS.with(|slot| *slot.borrow_mut() = None);
    STATUS_TIMER_STARTUP.with(|slot| *slot.borrow_mut() = None);
    STATUS_TIMER_SERVICE.with(|slot| *slot.borrow_mut() = None);
    STATUS_TIMER_SETTINGS.with(|slot| *slot.borrow_mut() = None);
    AOT_MENU_ITEM.with(|slot| *slot.borrow_mut() = None);
    TRAY_ICON.with(|slot| *slot.borrow_mut() = None);
    Ok(())
}
