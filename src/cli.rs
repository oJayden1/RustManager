use crate::config::ActiveTab;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CliArgs {
    pub minimized: bool,
    pub tab: Option<ActiveTab>,
    pub from_ifeo: bool,
    pub from_task: bool,
    pub elevated_relaunch: bool,
    pub restore_taskmgr: bool,
    pub install_program_files: bool,
    pub remove_start_menu_shortcut: bool,
    pub diag: bool,
    pub quit: bool,
}

impl CliArgs {
    pub fn parse_from_env() -> Self {
        Self::parse(std::env::args().skip(1))
    }

    pub fn parse<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        let mut iter = args.into_iter();
        while let Some(raw) = iter.next() {
            let arg = raw.as_ref();
            match arg.to_ascii_lowercase().as_str() {
                "--minimized" | "--tray" => parsed.minimized = true,
                "--from-ifeo" => {
                    parsed.from_ifeo = true;
                    // Windows IFEO appends the original target path (e.g. taskmgr.exe)
                    // immediately after our configured arguments; ignore it safely.
                }
                "--from-task" => parsed.from_task = true,
                "--elevated-relaunch" => parsed.elevated_relaunch = true,
                "--restore-taskmgr" => parsed.restore_taskmgr = true,
                "--install-program-files" => parsed.install_program_files = true,
                "--remove-start-menu-shortcut" => parsed.remove_start_menu_shortcut = true,
                "--diag" => parsed.diag = true,
                "--quit" | "--exit" => parsed.quit = true,
                "--tab" => {
                    if let Some(val) = iter.next() {
                        parsed.tab = ActiveTab::parse(val.as_ref());
                    }
                }
                other if other.starts_with("--tab=") => {
                    if let Some(val) = other.split_once('=').map(|(_, v)| v) {
                        parsed.tab = ActiveTab::parse(val);
                    }
                }
                _ => {
                    // Safely ignore unknown positional arguments (e.g., taskmgr.exe passed by IFEO).
                }
            }
        }
        parsed
    }
}

pub fn should_relaunch_elevated(run_as_admin: bool, is_elevated: bool, args: &CliArgs) -> bool {
    run_as_admin
        && !is_elevated
        && !args.elevated_relaunch
        && !args.from_task
        && !args.from_ifeo
        && !args.quit
        && !args.restore_taskmgr
        && !args.install_program_files
        && !args.remove_start_menu_shortcut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ifeo_invocation_without_failing() {
        let args = CliArgs::parse(["--from-ifeo", r"C:\Windows\System32\Taskmgr.exe", "/7"]);
        assert!(args.from_ifeo);
        assert!(!args.minimized);
        assert!(!args.quit);
    }

    #[test]
    fn parses_minimized_and_tab_flags() {
        let args = CliArgs::parse(["--minimized", "--tab", "performance"]);
        assert!(args.minimized);
        assert_eq!(args.tab, Some(ActiveTab::Performance));

        let args_eq = CliArgs::parse(["--tab=services"]);
        assert_eq!(args_eq.tab, Some(ActiveTab::Services));
    }

    #[test]
    fn parses_restore_and_quit_flags() {
        assert!(CliArgs::parse(["--restore-taskmgr"]).restore_taskmgr);
        assert!(CliArgs::parse(["--install-program-files"]).install_program_files);
        assert!(CliArgs::parse(["--remove-start-menu-shortcut"]).remove_start_menu_shortcut);
        assert!(CliArgs::parse(["--diag"]).diag);
        assert!(CliArgs::parse(["--quit"]).quit);
        assert!(CliArgs::parse(["--from-task"]).from_task);
        assert!(CliArgs::parse(["--elevated-relaunch"]).elevated_relaunch);
    }

    #[test]
    fn uac_relaunch_guard_prevents_loops() {
        let normal = CliArgs::default();
        assert!(should_relaunch_elevated(true, false, &normal));
        assert!(!should_relaunch_elevated(false, false, &normal));
        assert!(!should_relaunch_elevated(true, true, &normal));
        assert!(!should_relaunch_elevated(
            true,
            false,
            &CliArgs::parse(["--elevated-relaunch"])
        ));
        assert!(!should_relaunch_elevated(
            true,
            false,
            &CliArgs::parse(["--from-task"])
        ));
        assert!(!should_relaunch_elevated(
            true,
            false,
            &CliArgs::parse(["--from-ifeo", r"C:\Windows\System32\taskmgr.exe"])
        ));
        assert!(!should_relaunch_elevated(
            true,
            false,
            &CliArgs::parse(["--quit"])
        ));
    }
}
