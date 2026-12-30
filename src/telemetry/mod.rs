pub mod processes;
pub mod sensors;
pub mod services;
pub mod startup;

use std::collections::HashSet;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::config::ActiveTab;
use crate::telemetry::processes::{
    filter_and_sort_with_expanded, ProcessCollector, ProcessEntry, ProcessSortColumn,
};
use crate::telemetry::sensors::{PerfSnapshot, SensorCollector};

pub const MAX_PROCESS_ROWS: usize = 200;

#[derive(Debug, Clone)]
pub enum WorkerCommand {
    SetVisible(bool),
    SetActiveTab(ActiveTab),
    SetInterval(Duration),
    SetPaused(bool),
    SetProcessFilter {
        query: String,
        sort_col: Option<ProcessSortColumn>,
        sort_desc: bool,
        group_apps: bool,
        expanded_groups: HashSet<String>,
    },
    RefreshOnce,
    Shutdown,
}

#[derive(Debug, Clone, Default)]
pub struct StatusBarSummary {
    pub cpu_pct: f32,
    pub cpu_temp_c: Option<f32>,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub mem_util_pct: f32,
    pub disk_active_pct: f32,
    pub gpu_pct: f32,
    pub gpu_temp_c: Option<f32>,
}

#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub total_process_count: usize,
    pub processes: Option<Vec<ProcessEntry>>,
    pub perf: Option<PerfSnapshot>,
    pub summary: StatusBarSummary,
}

fn summary_from_perf(perf: &PerfSnapshot) -> StatusBarSummary {
    let gpu = perf.gpu1.as_ref().unwrap_or(&perf.gpu0);
    StatusBarSummary {
        cpu_pct: perf.cpu_util_pct,
        cpu_temp_c: perf.cpu_temp_c,
        mem_used_bytes: perf.mem_used_bytes,
        mem_total_bytes: perf.mem_total_bytes,
        mem_util_pct: perf.mem_util_pct,
        disk_active_pct: perf.disk_active_pct,
        gpu_pct: gpu.util_pct,
        gpu_temp_c: gpu.temp_c,
    }
}

/// Dedicated background telemetry thread.
/// Completely parks on `mpsc::Receiver::recv()` whenever the window is hidden
/// in the system tray (or on static tabs) so background CPU usage stays ~0%.
pub struct TelemetryWorker {
    tx: Sender<WorkerCommand>,
    handle: Option<JoinHandle<()>>,
}

impl TelemetryWorker {
    pub fn spawn(
        initial_visible: bool,
        initial_tab: ActiveTab,
        initial_interval: Duration,
        initial_group_apps: bool,
        on_snapshot: impl Fn(TelemetrySnapshot) + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<WorkerCommand>();
        let handle = std::thread::Builder::new()
            .name("rustmanager-telemetry".into())
            .spawn(move || {
                // Initialize STA COM on the worker thread so SHGetFileInfoW resolves shell icons reliably.
                let _com_sta = crate::platform::icons::ComStaGuard::new();
                let mut visible = initial_visible;
                let mut active_tab = initial_tab;
                let mut interval = initial_interval.max(Duration::from_millis(500));

                let mut sys = sysinfo::System::new().expect("Failed to initialize sysinfo");
                let mut proc_collector = ProcessCollector::new(&mut sys);
                let mut sensor_collector = SensorCollector::new(&mut sys);

                let mut cached_procs: Vec<ProcessEntry> = Vec::new();
                let mut filter_query = String::new();
                let mut sort_col: Option<ProcessSortColumn> = Some(ProcessSortColumn::Cpu);
                let mut sort_desc = true;
                let mut group_apps = initial_group_apps;
                let mut expanded_groups: HashSet<String> = HashSet::new();
                let mut paused = false;
                let mut last_summary = StatusBarSummary::default();

                // Prime initial sample immediately if starting visible.
                if visible {
                    let perf = sensor_collector.collect(&mut sys, active_tab == ActiveTab::Performance);
                    last_summary = summary_from_perf(&perf);
                    match active_tab {
                        ActiveTab::Processes => {
                            cached_procs = proc_collector
                                .refresh(&mut sys, &sensor_collector.last_gpu_by_pid);
                            let filtered = filter_and_sort_with_expanded(
                                &cached_procs,
                                &filter_query,
                                sort_col,
                                sort_desc,
                                group_apps,
                                &expanded_groups,
                                MAX_PROCESS_ROWS,
                            );
                            on_snapshot(TelemetrySnapshot {
                                total_process_count: cached_procs.len(),
                                processes: Some(filtered),
                                perf: None,
                                summary: last_summary.clone(),
                            });
                        }
                        ActiveTab::Performance => {
                            on_snapshot(TelemetrySnapshot {
                                total_process_count: perf.process_count,
                                processes: None,
                                perf: Some(perf),
                                summary: last_summary.clone(),
                            });
                        }
                        _ => {}
                    }
                }

                loop {
                    let should_poll = visible
                        && ((active_tab == ActiveTab::Processes && !paused)
                            || active_tab == ActiveTab::Performance);

                    let msg = if should_poll {
                        match rx.recv_timeout(interval) {
                            Ok(cmd) => Some(cmd),
                            Err(RecvTimeoutError::Timeout) => None,
                            Err(RecvTimeoutError::Disconnected) => break,
                        }
                    } else {
                        // Parked indefinitely — 0% CPU while hidden in tray or on static tabs.
                        match rx.recv() {
                            Ok(cmd) => Some(cmd),
                            Err(_) => break,
                        }
                    };

                    let mut filter_only_update = false;
                    if let Some(cmd) = msg {
                        match cmd {
                            WorkerCommand::SetVisible(v) => {
                                visible = v;
                                if !v {
                                    cached_procs.clear();
                                    cached_procs.shrink_to_fit();
                                    proc_collector.trim_caches();
                                    continue;
                                }
                            }
                            WorkerCommand::SetActiveTab(tab) => active_tab = tab,
                            WorkerCommand::SetInterval(d) => {
                                interval = d.max(Duration::from_millis(500));
                                continue;
                            }
                            WorkerCommand::SetPaused(p) => {
                                paused = p;
                                if paused {
                                    continue;
                                }
                            }
                            WorkerCommand::SetProcessFilter {
                                query,
                                sort_col: sc,
                                sort_desc: sd,
                                group_apps: ga,
                                expanded_groups: eg,
                            } => {
                                filter_query = query;
                                sort_col = sc;
                                sort_desc = sd;
                                group_apps = ga;
                                expanded_groups = eg;
                                filter_only_update = true;
                            }
                            WorkerCommand::RefreshOnce => {}
                            WorkerCommand::Shutdown => break,
                        }
                    }

                    if !visible {
                        continue;
                    }

                    if filter_only_update && !cached_procs.is_empty() {
                        let filtered = filter_and_sort_with_expanded(
                            &cached_procs,
                            &filter_query,
                            sort_col,
                            sort_desc,
                            group_apps,
                            &expanded_groups,
                            MAX_PROCESS_ROWS,
                        );
                        on_snapshot(TelemetrySnapshot {
                            total_process_count: cached_procs.len(),
                            processes: Some(filtered),
                            perf: None,
                            summary: last_summary.clone(),
                        });
                        continue;
                    }

                    match active_tab {
                        ActiveTab::Processes => {
                            let perf = sensor_collector.collect(&mut sys, false);
                            last_summary = summary_from_perf(&perf);
                            cached_procs = proc_collector
                                .refresh(&mut sys, &sensor_collector.last_gpu_by_pid);
                            let filtered = filter_and_sort_with_expanded(
                                &cached_procs,
                                &filter_query,
                                sort_col,
                                sort_desc,
                                group_apps,
                                &expanded_groups,
                                MAX_PROCESS_ROWS,
                            );
                            on_snapshot(TelemetrySnapshot {
                                total_process_count: cached_procs.len(),
                                processes: Some(filtered),
                                perf: None,
                                summary: last_summary.clone(),
                            });
                        }
                        ActiveTab::Performance => {
                            let perf = sensor_collector.collect(&mut sys, true);
                            last_summary = summary_from_perf(&perf);
                            on_snapshot(TelemetrySnapshot {
                                total_process_count: perf.process_count,
                                processes: None,
                                perf: Some(perf),
                                summary: last_summary.clone(),
                            });
                        }
                        _ => {}
                    }
                }
            })
            .expect("Failed to spawn telemetry worker thread");

        Self {
            tx,
            handle: Some(handle),
        }
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn shutdown(&mut self) {
        let _ = self.tx.send(WorkerCommand::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TelemetryWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}
