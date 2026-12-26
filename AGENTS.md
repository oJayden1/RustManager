# AGENTS.md — RustManager

Non-negotiable engineering and design rules for this repository. Every task, change, and suggestion must adhere to these rules without exception.

---

## 1. Product Philosophy

- **Focused Daily Driver:** RustManager is a clean, focused, daily-driver Windows 11 Task Manager replacement written in pure Rust—**not** a bloated all-in-one suite. Deep hardware diagnostics are handled separately by HWiNFO.
- **Strict Scope:** Only include these five views:
  1. **Processes**
  2. **Performance** (including CPU/GPU temperatures, clocks, VRAM, and wattage)
  3. **Startup Apps**
  4. **Services**
  5. **Settings** (minimal)
- **No Unrequested Features:** Never add AI assistants, Telegram bots, CPU/power governors, kill lists, telemetry dashboards, or any other bloat.

## 2. Visual Design (Windows 11 Fluent Design)

- **UI Framework & Style:** Use **Slint** with the built-in `fluent` style (`SLINT_STYLE=fluent`).
- **Native Win32 DWM Integration:** Combine Slint with Win32 DWM APIs for:
  - Real Windows 11 Mica backdrop (`DWMWA_SYSTEMBACKDROP_TYPE`).
  - Automatic dark/light mode sync (`DWMWA_USE_IMMERSIVE_DARK_MODE`).
  - Rounded window corners.
  - Windows system accent color sync.
- **Typography & Iconography:**
  - Use `Segoe UI Variable` for all text.
  - Use `Segoe Fluent Icons` for icons, with clean vector fallbacks.
- **Visual Restraint:** Match the spacing, typography hierarchy, subtle card borders, and calm visual restraint of native Windows 11 Task Manager and RustyFiles.

## 3. Native Single-Binary & Efficiency Rules

- **Pure Native Windows GUI:** Release builds must set `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` so a console window never flashes.
- **Zero Web/Runtime Bloat:** No Electron, no Tauri, no WebView2, and no external runtime dependencies. Everything must compile into a single, self-contained `.exe`.
- **Resource Budgets:**
  - Idle tray RAM: **< 30 MB**
  - Open-window RAM: **< 50 MB**
  - Tray CPU usage: **near 0%** (pause UI polling when the window is hidden in the system tray)
- **Non-Blocking UI Thread:** Never block the UI thread. All process, sensor, and service polling must run on a dedicated background thread communicating with the UI via channels or immutable snapshots.

## 4. Windows System Safety

- **Elevation Checks:** Any Registry or Task Scheduler modification must explicitly verify administrator elevation before attempting changes.
- **Atomic Error Handling:** Handle errors cleanly so modifications never leave behind half-applied state.
- **Reliable Revert Path:** Every Registry or Task Scheduler change must have a reliable, documented revert path.
