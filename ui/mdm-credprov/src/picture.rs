// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The MyDM picture on the work-account tile (owner, 5 Dec 2026): `ui/assets/mydm-tile-flat.bmp`
//! on Windows 10 and 11, the glossy `mydm-tile.bmp` in the Windows 7 to 8.1 build (192 x 192,
//! 24-bit, drawn by `ui/assets/make-icon.py`), embedded in the DLL and handed to LogonUI as a DIB
//! section, which LogonUI owns and frees.

use windows::Win32::Graphics::Gdi::{
    CreateDIBSection, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, HBITMAP,
};

/// The sign-in screen is dark in Windows' light and dark mode alike and doesn't tell which one is
/// on, so there is one flat picture, the dark-mode mark.
#[cfg(not(target_vendor = "win7"))]
static TILE_BMP: &[u8] = include_bytes!("../../assets/mydm-tile-flat.bmp");
#[cfg(target_vendor = "win7")]
static TILE_BMP: &[u8] = include_bytes!("../../assets/mydm-tile.bmp");

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The tile picture as a new bitmap, or `None` if the embedded file isn't a plain bottom-up
/// 24- or 32-bit BMP (a build mistake: the tile then shows Windows' default picture).
pub fn tile_bitmap() -> Option<HBITMAP> {
    let b = TILE_BMP;
    if b.get(0..2)? != b"BM" {
        return None;
    }
    let bits_at = u32_at(b, 10)? as usize;
    let header = b.get(14..14 + std::mem::size_of::<BITMAPINFOHEADER>())?;
    let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            header.as_ptr(),
            &mut info.bmiHeader as *mut BITMAPINFOHEADER as *mut u8,
            header.len(),
        )
    };
    let h = &info.bmiHeader;
    if h.biWidth <= 0
        || h.biHeight <= 0
        || !(h.biBitCount == 24 || h.biBitCount == 32)
        || h.biCompression != 0
    {
        return None;
    }
    let stride = ((h.biWidth as usize * h.biBitCount as usize).div_ceil(32)) * 4;
    let size = stride * h.biHeight as usize;
    let pixels = b.get(bits_at..bits_at + size)?;
    let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
    let bmp = unsafe { CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0) }.ok()?;
    if bits.is_null() {
        return None;
    }
    unsafe { std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u8, size) };
    Some(bmp)
}

/// The work-account tile's QR code (contract §23.8) as a new top-down 32-bit bitmap from
/// [`crate::signin_text::qr_pixels`]: dark modules on white with the quiet zone.
pub fn qr_bitmap(side: usize, pixels: &[u32]) -> Option<HBITMAP> {
    if side == 0 || pixels.len() != side * side {
        return None;
    }
    let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
    info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = side as i32;
    // Negative: rows from the top.
    info.bmiHeader.biHeight = -(side as i32);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
    let bmp = unsafe { CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0) }.ok()?;
    if bits.is_null() {
        return None;
    }
    unsafe { std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u32, pixels.len()) };
    Some(bmp)
}
