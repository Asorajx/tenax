// Reads an item's owner and access list from Windows. Read-only.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};

use windows::Win32::Foundation::{ERROR_CANCELLED, HLOCAL, HWND, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, LookupAccountSidW,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};
use windows::Win32::Storage::FileSystem::GetDriveTypeW;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PICKFOLDERS, FileOpenDialog,
    IFileOpenDialog, SIGDN_FILESYSPATH,
};
use windows::core::{HRESULT, PCWSTR, PWSTR};

use super::{Access, Entry};

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

// An existing full path on this PC. Network places are refused, since reading them would go over
// the network.
pub fn local_path(text: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(text);
    let drive = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) => Some(letter as char),
            _ => None,
        },
        _ => None,
    };
    let Some(letter) = drive.filter(|_| path.has_root()) else {
        return Err("Enter a full path on this PC, such as C:\\Users.".to_string());
    };
    // 4 is Windows' number for a network drive.
    let root = wide(format!("{letter}:\\").as_ref());
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == 4 {
        return Err("That is a network drive, so it was not read.".to_string());
    }
    if !path.exists() {
        return Err("Nothing was found at that path.".to_string());
    }
    Ok(path)
}

// The account's name, or its identifier when Windows has no name for it.
unsafe fn account(sid: PSID) -> (String, String) {
    unsafe {
        let mut text = PWSTR::null();
        let id = match ConvertSidToStringSidW(sid, &mut text) {
            Ok(()) => {
                let id = text.to_string().unwrap_or_default();
                LocalFree(Some(HLOCAL(text.0.cast())));
                id
            }
            Err(_) => String::new(),
        };

        let mut name = [0u16; 257];
        let mut domain = [0u16; 257];
        let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
        let mut kind = SID_NAME_USE::default();
        let found = LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_length,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_length,
            &mut kind,
        );
        let label = match found {
            Ok(()) => String::from_utf16_lossy(&name[..name_length as usize]),
            Err(_) => id.clone(),
        };
        (id, label)
    }
}

pub fn access(path: &Path) -> Result<Access, String> {
    let name = wide(path.as_os_str());
    let mut owner = PSID::default();
    let mut list: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut list),
            None,
            &mut descriptor,
        )
    }
    .ok()
    .map_err(|error| {
        format!(
            "Windows would not give the permissions. {}",
            error.message()
        )
    })?;

    // The owner and list point into the descriptor, so it is freed only after both are copied.
    let owner = unsafe { account(owner) }.1;
    let entries = (!list.is_null()).then(|| {
        let count = unsafe { (*list).AceCount };
        (0..u32::from(count))
            .filter_map(|index| {
                let mut ace: *mut c_void = std::ptr::null_mut();
                unsafe { GetAce(list, index, &mut ace) }.ok()?;
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                // 0 allows and 1 denies. Both have the same shape. Other kinds are rare.
                let kind = unsafe { (*ace).Header.AceType };
                if kind > 1 {
                    return None;
                }
                let sid = PSID(unsafe { &raw mut (*ace).SidStart }.cast());
                let (sid, name) = unsafe { account(sid) };
                Some(Entry {
                    sid,
                    name,
                    allow: kind == 0,
                    mask: unsafe { (*ace).Mask },
                    flags: unsafe { (*ace).Header.AceFlags },
                })
            })
            .collect()
    });
    unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    Ok(Access { owner, entries })
}

pub fn choose(owner: isize) -> Result<Option<PathBuf>, String> {
    let failed = |_| "Tenax could not open the folder picker.".to_string();
    // COM is started and stopped on this thread, and the returned text is freed.
    unsafe {
        let started = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let chosen = (|| {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetOptions(
                dialog.GetOptions()?
                    | FOS_PICKFOLDERS
                    | FOS_FORCEFILESYSTEM
                    | FOS_NOCHANGEDIR
                    | FOS_DONTADDTORECENT,
            )?;
            if let Err(error) = dialog.Show(Some(HWND(owner as *mut _))) {
                if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) {
                    return Ok(None);
                }
                return Err(error);
            }
            let name = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path = name.to_string().ok().map(PathBuf::from);
            CoTaskMemFree(Some(name.0 as *const _));
            windows::core::Result::Ok(path)
        })();
        if started {
            CoUninitialize();
        }
        chosen.map_err(failed)
    }
}
