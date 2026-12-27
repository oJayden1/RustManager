use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::app_info::{APP_ID, LEGACY_APP_ID};

pub const MIN_REFRESH_MS: u64 = 500;
pub const MAX_REFRESH_MS: u64 = 5000;
pub const DEFAULT_REFRESH_MS: u64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ThemePreset {
    #[default]
    WindowsSystem,
    TaskManager,
    RustyFiles,
    MidnightBlue,
    Emerald,
    Amber,
    Rose,
    ObsidianAmoled,
    Custom,
}

impl ThemePreset {
    pub const ALL: [ThemePreset; 9] = [
        ThemePreset::WindowsSystem,
        ThemePreset::TaskManager,
        ThemePreset::RustyFiles,
        ThemePreset::MidnightBlue,
        ThemePreset::Emerald,
        ThemePreset::Amber,
        ThemePreset::Rose,
        ThemePreset::ObsidianAmoled,
        ThemePreset::Custom,
    ];

    pub fn as_index(self) -> i32 {
        match self {
            ThemePreset::WindowsSystem => 0,
            ThemePreset::TaskManager => 1,
            ThemePreset::RustyFiles => 2,
            ThemePreset::MidnightBlue => 3,
            ThemePreset::Emerald => 4,
            ThemePreset::Amber => 5,
            ThemePreset::Rose => 6,
            ThemePreset::ObsidianAmoled => 7,
            ThemePreset::Custom => 8,
        }
    }

    pub fn from_index(idx: i32) -> Self {
        Self::ALL
            .get(idx.max(0) as usize)
            .copied()
            .unwrap_or(ThemePreset::WindowsSystem)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ActiveTab {
    #[default]
    Processes,
    Performance,
    Startup,
    Services,
    Settings,
}

impl ActiveTab {
    pub fn as_index(self) -> i32 {
        match self {
            ActiveTab::Processes => 0,
            ActiveTab::Performance => 1,
            ActiveTab::Startup => 2,
            ActiveTab::Services => 3,
            ActiveTab::Settings => 4,
        }
    }

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => ActiveTab::Performance,
            2 => ActiveTab::Startup,
            3 => ActiveTab::Services,
            4 => ActiveTab::Settings,
            _ => ActiveTab::Processes,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ActiveTab::Processes => "processes",
            ActiveTab::Performance => "performance",
            ActiveTab::Startup => "startup",
            ActiveTab::Services => "services",
            ActiveTab::Settings => "settings",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "processes" | "process" | "proc" => Some(ActiveTab::Processes),
            "performance" | "perf" => Some(ActiveTab::Performance),
            "startup" => Some(ActiveTab::Startup),
            "services" | "service" => Some(ActiveTab::Services),
            "settings" | "setting" => Some(ActiveTab::Settings),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum StartupPrivilege {
    Standard,
    #[default]
    Elevated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub refresh_interval_ms: u64,
    pub theme: ThemeMode,
    pub theme_preset: ThemePreset,
    /// Custom HSL accent color (0..360, 0..100, 0..100).
    pub custom_hue: f32,
    pub custom_sat: f32,
    pub custom_light: f32,
    pub use_mica: bool,
    pub close_to_tray: bool,
    pub always_on_top: bool,
    pub nav_collapsed: bool,
    pub start_minimized: bool,
    pub ctrl_shift_esc_hook: bool,
    pub run_as_admin: bool,
    pub startup_privilege: StartupPrivilege,
    pub group_processes_by_app: bool,
    pub default_tab: ActiveTab,
    pub show_system_processes: bool,
    pub window_width: u32,
    pub window_height: u32,
    pub window_x: Option<i32>,
    pub window_y: Option<i32>,
    pub window_maximized: bool,
    /// Backup of any pre-existing IFEO `Debugger` value on `taskmgr.exe`.
    pub previous_ifeo_debugger: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            refresh_interval_ms: DEFAULT_REFRESH_MS,
            theme: ThemeMode::System,
            theme_preset: ThemePreset::WindowsSystem,
            custom_hue: 210.0,
            custom_sat: 72.0,
            custom_light: 66.0,
            use_mica: true,
            close_to_tray: true,
            always_on_top: false,
            nav_collapsed: false,
            start_minimized: false,
            ctrl_shift_esc_hook: true,
            run_as_admin: false,
            startup_privilege: StartupPrivilege::Elevated,
            group_processes_by_app: false,
            default_tab: ActiveTab::Processes,
            show_system_processes: true,
            window_width: 1120,
            window_height: 740,
            window_x: None,
            window_y: None,
            window_maximized: false,
            previous_ifeo_debugger: None,
        }
    }
}

impl Config {
    pub fn normalized(mut self) -> Self {
        self.refresh_interval_ms = self
            .refresh_interval_ms
            .clamp(MIN_REFRESH_MS, MAX_REFRESH_MS);
        self.custom_hue = if self.custom_hue.is_finite() {
            self.custom_hue.rem_euclid(360.0)
        } else {
            210.0
        };
        self.custom_sat = if self.custom_sat.is_finite() {
            self.custom_sat.clamp(0.0, 100.0)
        } else {
            72.0
        };
        self.custom_light = if self.custom_light.is_finite() {
            self.custom_light.clamp(15.0, 90.0)
        } else {
            66.0
        };
        self.window_width = self.window_width.clamp(760, 7680);
        self.window_height = self.window_height.clamp(500, 4320);
        self
    }

    pub fn config_path() -> PathBuf {
        if let Some(roaming) = roaming_appdata_dir() {
            return roaming.join(APP_ID).join("config.toml");
        }
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("config.toml")))
            .unwrap_or_else(|| PathBuf::from("config.toml"))
    }

    pub fn legacy_config_path() -> Option<PathBuf> {
        roaming_appdata_dir().map(|roaming| roaming.join(LEGACY_APP_ID).join("config.toml"))
    }

    pub fn load() -> Self {
        let target = Self::config_path();
        let legacy = Self::legacy_config_path();
        Self::load_with_migration(&target, legacy.as_deref())
    }

    pub fn load_with_migration(target: &Path, legacy: Option<&Path>) -> Self {
        if target.exists() {
            return Self::load_from(target);
        }
        if let Some(old_path) = legacy {
            if old_path.is_file() {
                let migrated = Self::load_from(old_path);
                let _ = migrated.save_to(target);
                return migrated;
            }
        }
        Self::default()
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        toml::from_str::<Config>(&raw)
            .unwrap_or_default()
            .normalized()
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&Self::config_path())
    }

    /// Atomic save: write temp file, flush/sync, then rename over target.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(&self.clone().normalized())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_path = path.with_extension("toml.tmp");
        {
            use std::io::Write;
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
        }
        if let Err(first_err) = fs::rename(&tmp_path, path) {
            std::thread::sleep(std::time::Duration::from_millis(15));
            fs::rename(&tmp_path, path).map_err(|_| first_err)?;
        }
        Ok(())
    }
}

fn roaming_appdata_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows::Win32::System::Com::CoTaskMemFree;
        use windows::Win32::UI::Shell::{
            FOLDERID_RoamingAppData, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
        };

        unsafe {
            if let Ok(pwstr) = SHGetKnownFolderPath(&FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, None)
            {
                let res = pwstr.to_string().ok();
                CoTaskMemFree(Some(pwstr.0 as *const c_void));
                if let Some(dir) = res.filter(|s| !s.is_empty()) {
                    return Some(PathBuf::from(dir));
                }
            }
        }
    }
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(appdata));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(profile).join("AppData").join("Roaming"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_values_match_approved_rules() {
        let cfg = Config::default();
        assert!(cfg.close_to_tray);
        assert!(cfg.use_mica);
        assert!(cfg.ctrl_shift_esc_hook);
        assert!(!cfg.start_minimized);
        assert_eq!(cfg.startup_privilege, StartupPrivilege::Elevated);
        assert_eq!(cfg.theme_preset, ThemePreset::WindowsSystem);
        assert_eq!(cfg.refresh_interval_ms, 1000);
    }

    #[test]
    fn clamps_invalid_ranges() {
        let cfg = Config {
            refresh_interval_ms: 10,
            custom_hue: 420.0,
            custom_sat: 150.0,
            custom_light: 2.0,
            window_width: 100,
            window_height: 200,
            ..Default::default()
        }
        .normalized();
        assert_eq!(cfg.refresh_interval_ms, MIN_REFRESH_MS);
        assert!((cfg.custom_hue - 60.0).abs() < 0.01);
        assert_eq!(cfg.custom_sat, 100.0);
        assert_eq!(cfg.custom_light, 15.0);
        assert_eq!(cfg.window_width, 760);
        assert_eq!(cfg.window_height, 500);
    }

    #[test]
    fn round_trips_via_temp_file() {
        let dir = std::env::temp_dir().join(format!("rustmanager_cfg_test_{}", std::process::id()));
        let path = dir.join("config.toml");
        let original = Config {
            refresh_interval_ms: 2000,
            theme: ThemeMode::Dark,
            theme_preset: ThemePreset::RustyFiles,
            custom_hue: 265.5,
            custom_sat: 55.0,
            custom_light: 72.0,
            use_mica: false,
            close_to_tray: false,
            start_minimized: true,
            ctrl_shift_esc_hook: false,
            startup_privilege: StartupPrivilege::Standard,
            default_tab: ActiveTab::Performance,
            window_width: 1280,
            window_height: 820,
            window_x: Some(120),
            window_y: Some(80),
            window_maximized: true,
            previous_ifeo_debugger: Some(r"C:\Tools\procexp.exe".into()),
            ..Default::default()
        };
        original.save_to(&path).expect("save_to failed");
        let loaded = Config::load_from(&path);
        assert_eq!(loaded.refresh_interval_ms, 2000);
        assert_eq!(loaded.theme, ThemeMode::Dark);
        assert_eq!(loaded.theme_preset, ThemePreset::RustyFiles);
        assert!((loaded.custom_hue - 265.5).abs() < 0.01);
        assert!(!loaded.use_mica);
        assert!(!loaded.close_to_tray);
        assert!(loaded.start_minimized);
        assert!(!loaded.ctrl_shift_esc_hook);
        assert_eq!(loaded.startup_privilege, StartupPrivilege::Standard);
        assert_eq!(loaded.default_tab, ActiveTab::Performance);
        assert_eq!(loaded.window_width, 1280);
        assert_eq!(loaded.window_height, 820);
        assert_eq!(loaded.window_x, Some(120));
        assert_eq!(loaded.window_y, Some(80));
        assert!(loaded.window_maximized);
        assert_eq!(
            loaded.previous_ifeo_debugger.as_deref(),
            Some(r"C:\Tools\procexp.exe")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_file_falls_back_to_defaults() {
        let dir = std::env::temp_dir().join(format!("rustmanager_cfg_bad_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, "not valid = [ toml").unwrap();
        let loaded = Config::load_from(&path);
        assert_eq!(loaded.refresh_interval_ms, DEFAULT_REFRESH_MS);
        assert_eq!(loaded.theme, ThemeMode::System);
        assert_eq!(loaded.theme_preset, ThemePreset::WindowsSystem);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_legacy_winpulse_config_only_when_target_missing() {
        let base = std::env::temp_dir().join(format!("rustmanager_migrate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let old_path = base.join("WinPulse").join("config.toml");
        let new_path = base.join("RustManager").join("config.toml");

        let legacy_cfg = Config {
            theme: ThemeMode::Dark,
            theme_preset: ThemePreset::RustyFiles,
            refresh_interval_ms: 2000,
            ..Default::default()
        };
        legacy_cfg.save_to(&old_path).unwrap();

        let migrated = Config::load_with_migration(&new_path, Some(&old_path));
        assert_eq!(migrated.theme, ThemeMode::Dark);
        assert_eq!(migrated.theme_preset, ThemePreset::RustyFiles);
        assert_eq!(migrated.refresh_interval_ms, 2000);
        assert!(new_path.is_file());
        assert!(old_path.is_file());

        // Existing target must NOT be overwritten by legacy file.
        let updated = Config {
            theme: ThemeMode::Light,
            theme_preset: ThemePreset::Emerald,
            ..Default::default()
        };
        updated.save_to(&new_path).unwrap();
        let reloaded = Config::load_with_migration(&new_path, Some(&old_path));
        assert_eq!(reloaded.theme, ThemeMode::Light);
        assert_eq!(reloaded.theme_preset, ThemePreset::Emerald);

        let _ = fs::remove_dir_all(&base);
    }
}
