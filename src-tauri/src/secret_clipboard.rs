// Copies a password so that Windows keeps it out of clipboard history and cloud sync,
// then clears it again if nothing else has been copied since.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::core::w;

const CLEAR_AFTER: Duration = Duration::from_secs(60);

// Windows' number for Unicode text.
const UNICODE_TEXT: u32 = 13;

// The clipboard's change number just after the last password was copied, or 0 for none.
static COPIED: AtomicU32 = AtomicU32::new(0);

// Another program may be holding the clipboard, so this tries a few times.
fn open(owner: Option<HWND>) -> windows::core::Result<()> {
    let mut result = unsafe { OpenClipboard(owner) };
    for _ in 0..10 {
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
        result = unsafe { OpenClipboard(owner) };
    }
    result
}

// Puts one kind of data on the open clipboard. Windows owns the memory once it accepts it.
unsafe fn put(format: u32, data: &[u16]) -> windows::core::Result<()> {
    unsafe {
        let memory = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(data))?;
        let target = GlobalLock(memory).cast::<u16>();
        if target.is_null() {
            let _ = GlobalFree(Some(memory));
            return Err(windows::core::Error::from_thread());
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), target, data.len());
        // Unlocking reports an "error" when the lock count reaches zero, which is expected.
        let _ = GlobalUnlock(memory);
        if let Err(error) = SetClipboardData(format, Some(HANDLE(memory.0))) {
            let _ = GlobalFree(Some(memory));
            return Err(error);
        }
    }
    Ok(())
}

// The markers go on first, so the password is never there without them.
unsafe fn fill(text: &[u16]) -> windows::core::Result<()> {
    unsafe {
        EmptyClipboard()?;
        for name in [
            w!("ExcludeClipboardContentFromMonitorProcessing"),
            w!("CanIncludeInClipboardHistory"),
            w!("CanUploadToCloudClipboard"),
        ] {
            // A zero means "no" for both of the last two.
            put(RegisterClipboardFormatW(name), &[0, 0])?;
        }
        put(UNICODE_TEXT, text)
    }
}

// Empties the clipboard only if it still holds what was copied at that change number.
fn clear_if_unchanged(number: u32) {
    if number == 0 || open(None).is_err() {
        return;
    }
    unsafe {
        if GetClipboardSequenceNumber() == number {
            let _ = EmptyClipboard();
        }
        let _ = CloseClipboard();
    }
}

pub fn clear() {
    clear_if_unchanged(COPIED.swap(0, Ordering::SeqCst));
}

#[tauri::command]
pub fn copy_secret(window: tauri::WebviewWindow, text: String) -> Result<(), String> {
    let failed = |_| "Windows did not allow the clipboard to be used".to_string();
    // Windows needs a window to own what is put on the clipboard.
    let owner = HWND(window.hwnd().map_err(|error| error.to_string())?.0);
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();

    open(Some(owner)).map_err(failed)?;
    let filled = unsafe { fill(&wide) };
    if filled.is_err() {
        // Nothing half-copied is left behind.
        let _ = unsafe { EmptyClipboard() };
    }
    let _ = unsafe { CloseClipboard() };
    filled.map_err(failed)?;

    let number = unsafe { GetClipboardSequenceNumber() };
    COPIED.store(number, Ordering::SeqCst);
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        clear_if_unchanged(number);
    });
    Ok(())
}
