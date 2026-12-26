use std::sync::Arc;

#[cfg(windows)]
mod win_hook {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::thread::JoinHandle;
    use std::time::Instant;
    use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_CONTROL, VK_ESCAPE, VK_MENU, VK_SHIFT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, GetMessageW, PostThreadMessageW, SetWindowsHookExW, UnhookWindowsHookEx,
        HC_ACTION, KBDLLHOOKSTRUCT, MSG, WH_KEYBOARD_LL, WM_KEYDOWN, WM_QUIT, WM_SYSKEYDOWN,
    };

    type TriggerCallback = Arc<dyn Fn() + Send + Sync + 'static>;

    static CALLBACK: Mutex<Option<TriggerCallback>> = Mutex::new(None);
    static LAST_FIRE_MS: AtomicU64 = AtomicU64::new(u64::MAX);
    static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

    fn now_ms() -> u64 {
        let epoch = MONOTONIC_EPOCH.get_or_init(Instant::now);
        epoch.elapsed().as_millis() as u64
    }

    fn key_down(vk: u16) -> bool {
        unsafe { (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0 }
    }

    unsafe extern "system" fn ll_keyboard_proc(
        n_code: i32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        if n_code == HC_ACTION as i32 {
            let msg = w_param.0 as u32;
            if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
                let kb = unsafe { &*(l_param.0 as *const KBDLLHOOKSTRUCT) };
                if kb.vkCode == VK_ESCAPE.0 as u32
                    && key_down(VK_CONTROL.0)
                    && key_down(VK_SHIFT.0)
                    && !key_down(VK_MENU.0)
                {
                    let now = now_ms();
                    let prev = LAST_FIRE_MS.load(Ordering::Relaxed);
                    if prev == u64::MAX || now.saturating_sub(prev) >= 150 {
                        LAST_FIRE_MS.store(now, Ordering::Relaxed);
                        if let Ok(guard) = CALLBACK.try_lock() {
                            if let Some(cb) = guard.as_ref() {
                                cb();
                            }
                        }
                    }
                    // Swallow Esc keydown so Windows does not also spawn taskmgr.exe.
                    return LRESULT(1);
                }
            }
        }
        unsafe { CallNextHookEx(None, n_code, w_param, l_param) }
    }

    pub struct HotkeyHook {
        thread_id: u32,
        handle: Option<JoinHandle<()>>,
    }

    impl HotkeyHook {
        pub fn start(on_trigger: TriggerCallback) -> Result<Self, String> {
            if let Ok(mut guard) = CALLBACK.lock() {
                *guard = Some(on_trigger);
            }

            let (ready_tx, ready_rx) = mpsc::channel::<Result<u32, String>>();
            let handle = std::thread::Builder::new()
                .name("rustmanager-hotkey".into())
                .spawn(move || unsafe {
                    let tid = GetCurrentThreadId();
                    let hook = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0)
                    {
                        Ok(h) => h,
                        Err(e) => {
                            let _ = ready_tx
                                .send(Err(format!("Failed to install Ctrl+Shift+Esc hook: {e}")));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(tid));

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                        // Blocking message pump: 0% idle CPU until a key event or WM_QUIT arrives.
                    }

                    let _ = UnhookWindowsHookEx(hook);
                })
                .map_err(|e| format!("Failed to spawn hotkey hook thread: {e}"))?;

            match ready_rx.recv() {
                Ok(Ok(thread_id)) => Ok(Self {
                    thread_id,
                    handle: Some(handle),
                }),
                Ok(Err(msg)) => {
                    let _ = handle.join();
                    Err(msg)
                }
                Err(_) => {
                    let _ = handle.join();
                    Err("Hotkey hook thread terminated unexpectedly.".into())
                }
            }
        }

        pub fn stop(&mut self) {
            if let Ok(mut guard) = CALLBACK.lock() {
                *guard = None;
            }
            if let Some(handle) = self.handle.take() {
                unsafe {
                    let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
                }
                let _ = handle.join();
            }
        }
    }

    impl Drop for HotkeyHook {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(not(windows))]
mod win_hook {
    use super::*;

    pub struct HotkeyHook;

    impl HotkeyHook {
        pub fn start(_on_trigger: Arc<dyn Fn() + Send + Sync + 'static>) -> Result<Self, String> {
            Err("Global hotkey hook is Windows-only.".into())
        }

        pub fn stop(&mut self) {}
    }
}

pub use win_hook::HotkeyHook;
