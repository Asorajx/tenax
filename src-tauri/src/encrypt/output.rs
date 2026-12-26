// Writes a new file so that only a finished one is ever left. It is written under a temporary
// name that Windows deletes by itself if Tenax stops for any reason, and only given its real name
// once it is complete. A file that is already there is never replaced.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

pub const EXISTS: &str = "A file with that name is already there. Choose another name.";

// Marks the open file to be deleted when it is closed, or takes the mark off again.
#[cfg(windows)]
fn delete_on_close(file: &File, delete: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
    // The handle is open for the whole call, and the size given is that of the value.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(std::io::Error::other)
}

#[cfg(not(windows))]
fn delete_on_close(_: &File, _: bool) -> std::io::Result<()> {
    Ok(())
}

fn create(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Write access and the right to delete, which the delete mark needs.
        options.access_mode(0x4000_0000 | 0x0001_0000);
    }
    options.open(path)
}

// Renames without ever replacing a file that appeared in the meantime.
#[cfg(windows)]
fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    use windows::core::PCWSTR;

    let wide = |path: &Path| -> Vec<u16> { path.as_os_str().encode_wide().chain([0]).collect() };
    let (from, to) = (wide(from), wide(to));
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(std::io::Error::other)
}

#[cfg(not(windows))]
fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::hard_link(from, to)?;
    std::fs::remove_file(from)
}

pub fn write(to: &Path, fill: impl FnOnce(&mut File) -> Result<(), String>) -> Result<(), String> {
    let mut part = to.as_os_str().to_owned();
    part.push(format!(".{}.tenax-part", std::process::id()));
    let part = PathBuf::from(part);
    let failed = |error: std::io::Error| format!("The file could not be saved there. {error}");

    let mut file = create(&part).map_err(failed)?;
    let done = delete_on_close(&file, true)
        .map_err(failed)
        .and_then(|()| fill(&mut file))
        .and_then(|()| file.sync_all().map_err(failed))
        .and_then(|()| delete_on_close(&file, false).map_err(failed));
    drop(file);

    let done = done.and_then(|()| {
        rename_new(&part, to).map_err(|error| {
            if to.exists() {
                EXISTS.to_string()
            } else {
                failed(error)
            }
        })
    });
    if done.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    done
}
