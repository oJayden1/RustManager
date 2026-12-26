/// RAII guard initializing a thread as a COM Single-Threaded Apartment (STA)
/// so shell APIs such as `SHGetFileInfoW` resolve icons reliably off the UI thread.
pub struct ComStaGuard {
    #[cfg(windows)]
    initialized: bool,
}

impl ComStaGuard {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            Self {
                initialized: hr.is_ok(),
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.initialized {
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

/// Small extracted RGBA icon buffer suitable for sending from background threads
/// to the Slint UI thread (`slint::Image` must be created on the UI thread).
#[derive(Debug, Clone)]
pub struct RawIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Converts top-down 32-bit BGRA bytes into RGBA, synthesizing opaque alpha from an optional
/// 32-bit monochrome mask buffer when all color alpha bytes are zero (legacy Win32 icons).
pub fn bgra_to_rgba(bgra: &[u8], mask_bgra: Option<&[u8]>) -> Vec<u8> {
    let all_alpha_zero = bgra.chunks_exact(4).all(|px| px[3] == 0);
    let mut rgba = Vec::with_capacity(bgra.len());

    if all_alpha_zero {
        if let Some(mask) = mask_bgra.filter(|m| m.len() == bgra.len()) {
            for (c, m) in bgra.chunks_exact(4).zip(mask.chunks_exact(4)) {
                // In Win32 icon AND masks, 0 = opaque pixel and non-zero (0xFF) = transparent.
                let opaque = m[0] == 0 && m[1] == 0 && m[2] == 0;
                if opaque {
                    rgba.extend_from_slice(&[c[2], c[1], c[0], 0xFF]);
                } else {
                    rgba.extend_from_slice(&[0, 0, 0, 0]);
                }
            }
            return rgba;
        }
    }

    for c in bgra.chunks_exact(4) {
        let a = if all_alpha_zero { 0xFF } else { c[3] };
        rgba.extend_from_slice(&[c[2], c[1], c[0], a]);
    }
    rgba
}

#[cfg(windows)]
mod win_icons {
    use super::*;
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
    };
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON};
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

    struct IconGuard(HICON);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(self.0);
                }
            }
        }
    }

    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.0.0));
                }
            }
        }
    }

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = ReleaseDC(None, self.0);
                }
            }
        }
    }

    unsafe fn read_bitmap_bgra(dc: HDC, hbm: HBITMAP, width: u32, height: u32) -> Option<Vec<u8>> {
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut buf = vec![0u8; (width as usize) * (height as usize) * 4];
        let lines = unsafe {
            GetDIBits(
                dc,
                hbm,
                0,
                height,
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if lines == 0 {
            None
        } else {
            Some(buf)
        }
    }

    pub fn extract_small_icon(path: &str) -> Option<RawIcon> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return None;
        }
        let wide: Vec<u16> = trimmed.encode_utf16().chain(std::iter::once(0)).collect();

        unsafe {
            let mut shfi = SHFILEINFOW::default();
            let res = SHGetFileInfoW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(0),
                Some(&mut shfi),
                std::mem::size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_SMALLICON,
            );
            if res == 0 || shfi.hIcon.is_invalid() {
                return None;
            }
            let _icon_guard = IconGuard(shfi.hIcon);

            let mut info = ICONINFO::default();
            if GetIconInfo(shfi.hIcon, &mut info).is_err() {
                return None;
            }
            let _color_guard = BitmapGuard(info.hbmColor);
            let _mask_guard = BitmapGuard(info.hbmMask);

            let dc = GetDC(None);
            if dc.is_invalid() {
                return None;
            }
            let _dc_guard = ScreenDcGuard(dc);

            if info.hbmColor.is_invalid() {
                return None;
            }

            let mut bm = BITMAP::default();
            let got = GetObjectW(
                HGDIOBJ(info.hbmColor.0),
                std::mem::size_of::<BITMAP>() as i32,
                Some(&mut bm as *mut BITMAP as *mut c_void),
            );
            if got == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 || bm.bmWidth > 128 || bm.bmHeight > 128
            {
                return None;
            }

            let width = bm.bmWidth as u32;
            let height = bm.bmHeight as u32;
            let color_bgra = read_bitmap_bgra(dc, info.hbmColor, width, height)?;

            let mask_bgra = if !info.hbmMask.is_invalid() {
                read_bitmap_bgra(dc, info.hbmMask, width, height)
            } else {
                None
            };

            let rgba = bgra_to_rgba(&color_bgra, mask_bgra.as_deref());
            Some(RawIcon {
                width,
                height,
                rgba,
            })
        }
    }
}

#[cfg(not(windows))]
mod win_icons {
    use super::*;

    pub fn extract_small_icon(_path: &str) -> Option<RawIcon> {
        None
    }
}

pub fn extract_small_icon(path: &str) -> Option<RawIcon> {
    win_icons::extract_small_icon(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_32bit_bgra_with_alpha_to_rgba() {
        let bgra = [10u8, 20, 30, 128, 40, 50, 60, 255];
        let rgba = bgra_to_rgba(&bgra, None);
        assert_eq!(rgba, vec![30, 20, 10, 128, 60, 50, 40, 255]);
    }

    #[test]
    fn synthesizes_alpha_from_and_mask_when_color_alpha_is_zero() {
        let color_bgra = [10u8, 20, 30, 0, 40, 50, 60, 0];
        // Pixel 0: mask = 0 (opaque), Pixel 1: mask = 0xFF (transparent)
        let mask_bgra = [0u8, 0, 0, 0, 255, 255, 255, 0];
        let rgba = bgra_to_rgba(&color_bgra, Some(&mask_bgra));
        assert_eq!(rgba, vec![30, 20, 10, 255, 0, 0, 0, 0]);
    }
}
