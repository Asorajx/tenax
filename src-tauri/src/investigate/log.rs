// Windows' own Event Log functions: exporting one of this PC's logs to a file, and reading the
// events in an exported file. Nothing here needs administrator rights, and the Security log is
// refused without them.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtExportLog, EvtExportLogChannelPath, EvtNext, EvtQuery,
    EvtQueryFilePath, EvtRender, EvtRenderEventXml,
};
use windows::core::{HRESULT, PCWSTR};

// The logs that can be collected: the name shown, Windows' name and the file name.
const LOGS: [(&str, &str, &str); 3] = [
    ("system", "System", "System.evtx"),
    (
        "powershell",
        "Microsoft-Windows-PowerShell/Operational",
        "PowerShell.evtx",
    ),
    (
        "defender",
        "Microsoft-Windows-Windows Defender/Operational",
        "Defender.evtx",
    ),
];

// The largest event read. Anything bigger is skipped.
const LARGEST: u32 = 1024 * 1024;

pub struct Source {
    pub channel: &'static str,
    pub file: &'static str,
}

pub fn source(id: &str) -> Result<Source, String> {
    LOGS.iter()
        .find(|log| log.0 == id)
        .map(|log| Source {
            channel: log.1,
            file: log.2,
        })
        .ok_or_else(|| "Tenax does not collect that log.".to_string())
}

// A handle that is closed when it goes out of scope.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // The handle came from the Event Log and is closed once.
        let _ = unsafe { EvtClose(self.0) };
    }
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

pub fn export(channel: &str, to: &Path) -> Result<(), String> {
    let channel_name = wide(channel.as_ref());
    let target = wide(to.as_os_str());
    let everything = wide("*".as_ref());
    // The three texts end with a zero and live until the call returns.
    unsafe {
        EvtExportLog(
            None,
            PCWSTR(channel_name.as_ptr()),
            PCWSTR(everything.as_ptr()),
            PCWSTR(target.as_ptr()),
            EvtExportLogChannelPath.0,
        )
    }
    .map_err(|error| {
        format!(
            "Windows did not export the {channel} log. {}",
            error.message()
        )
    })
}

// The XML of one event.
fn render(event: EVT_HANDLE, buffer: &mut Vec<u16>) -> windows::core::Result<Option<String>> {
    loop {
        let (mut used, mut properties) = (0, 0);
        // The size given is that of the buffer, in bytes.
        let result = unsafe {
            EvtRender(
                None,
                event,
                EvtRenderEventXml.0,
                (buffer.len() * 2) as u32,
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                &mut used,
                &mut properties,
            )
        };
        match result {
            Ok(()) => {
                let text = &buffer[..(used as usize / 2).min(buffer.len())];
                let text = text.strip_suffix(&[0]).unwrap_or(text);
                return Ok(Some(String::from_utf16_lossy(text)));
            }
            Err(error) if error.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) => {
                if used > LARGEST {
                    return Ok(None);
                }
                buffer.resize(used.div_ceil(2) as usize, 0);
            }
            Err(error) => return Err(error),
        }
    }
}

// Passes on each event in an exported log, oldest first, until told to stop. If the file cannot be
// read to the end, says why.
pub fn read(path: &Path, each: &mut dyn FnMut(&str) -> bool) -> Option<String> {
    let problem = |error: windows::core::Error| {
        Some(format!(
            "The log could not be read to the end. {}",
            error.message()
        ))
    };
    let file = wide(path.as_os_str());
    let everything = wide("*".as_ref());
    // Both texts end with a zero and live until the call returns.
    let query = match unsafe {
        EvtQuery(
            None,
            PCWSTR(file.as_ptr()),
            PCWSTR(everything.as_ptr()),
            EvtQueryFilePath.0,
        )
    } {
        Ok(handle) => Handle(handle),
        Err(error) => return problem(error),
    };
    let mut buffer = vec![0u16; 8192];
    loop {
        let mut handles = [0isize; 64];
        let mut count = 0;
        // The array holds as many handles as are asked for.
        if let Err(error) = unsafe { EvtNext(query.0, &mut handles, u32::MAX, 0, &mut count) } {
            if error.code() == HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) {
                return None;
            }
            return problem(error);
        }
        // Wrapped first, so every handle is closed even if reading stops early.
        let events: Vec<Handle> = handles[..count as usize]
            .iter()
            .map(|&handle| Handle(EVT_HANDLE(handle)))
            .collect();
        for event in &events {
            match render(event.0, &mut buffer) {
                Ok(Some(text)) => {
                    if !each(&text) {
                        return None;
                    }
                }
                // Passed on empty, so it is counted as not understood.
                Ok(None) => {
                    each("");
                }
                Err(error) => return problem(error),
            }
        }
    }
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigate::event;

    #[test]
    fn a_file_that_is_not_a_log_says_so() {
        let path = std::env::temp_dir().join(format!("tenax-fake-{}.evtx", std::process::id()));
        std::fs::write(&path, "not a log").unwrap();
        let mut count = 0;
        let problem = read(&path, &mut |_| {
            count += 1;
            true
        });
        std::fs::remove_file(path).unwrap();
        assert!(problem.is_some());
        assert_eq!(count, 0);
    }

    // Reads this PC's logs and prints only counts: cargo test -- --ignored --nocapture
    #[test]
    #[ignore]
    fn this_pcs_logs_can_be_collected_and_read() {
        let folder = std::env::temp_dir().join(format!("tenax-logs-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        for (_, channel, file) in LOGS {
            let path = folder.join(file);
            export(channel, &path).unwrap();
            let (mut read_ok, mut skipped, mut untimed) = (0, 0, 0);
            let started = std::time::Instant::now();
            let problem = read(&path, &mut |raw| {
                match event::parse(raw) {
                    Some(found) => {
                        read_ok += 1;
                        untimed += usize::from(found.time == 0);
                        let _ = event::summary(&found);
                    }
                    None => skipped += 1,
                }
                true
            });
            println!(
                "{channel}: {read_ok} read, {skipped} skipped, {untimed} without a time, {:?}, {:?}",
                problem,
                started.elapsed()
            );

            // Half of the file.
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
            let mut half = 0;
            let problem = read(&path, &mut |_| {
                half += 1;
                true
            });
            println!("  half the file: {half} read, {problem:?}");
        }
        assert!(export("Security", &folder.join("Security.evtx")).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
