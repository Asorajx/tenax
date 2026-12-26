// What only Windows and the file's location can tell: its signature and where it was downloaded
// from. Also the Windows file picker. Nothing here uses the network or changes anything.

use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Instant;

use windows::Win32::Foundation::{ERROR_CANCELLED, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext,
};
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_NODEREFERENCELINKS,
    FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
};
use windows::core::{HRESULT, HSTRING, PCWSTR, w};

use super::{Inside, card, hidden_secrets};
use crate::finding::{Finding, Status, Step, detail};
use crate::qr_scam::payload::clean;

#[derive(Debug)]
pub enum Signature {
    Signed(Option<String>),
    // Windows lists the file in one of its own signed catalogs, as it does for many system files.
    Catalog,
    Unsigned,
    Broken(&'static str),
    Unknown,
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn in_catalog(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let handle = HANDLE(file.as_raw_handle());
    for algorithm in [w!("SHA256"), w!("SHA1")] {
        // Each call gets buffers of the size it asked for, and every context is released.
        unsafe {
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None).is_err() {
                continue;
            }
            let mut length = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut length, None, None);
            let mut hash = vec![0u8; length as usize];
            let mut listed = false;
            if length > 0
                && CryptCATAdminCalcHashFromFileHandle2(
                    admin,
                    handle,
                    &mut length,
                    Some(hash.as_mut_ptr()),
                    None,
                )
                .is_ok()
            {
                let found = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
                if found != 0 {
                    listed = true;
                    let _ = CryptCATAdminReleaseCatalogContext(admin, found, 0);
                }
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if listed {
                return true;
            }
        }
    }
    false
}

// Asks Windows whether the file's signature is valid. Only what is already on this PC is used, so
// a withdrawn certificate is not noticed.
pub fn signature(path: &Path) -> Signature {
    let name = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(name.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // The structures outlive both calls, and the second call frees what the first one made.
    let (result, publisher) = unsafe {
        let result = WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        let publisher = (result == 0)
            .then(|| publisher(data.hWVTStateData))
            .flatten();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        (result, publisher)
    };
    match result as u32 {
        0 => Signature::Signed(publisher),
        // No signature of its own, or a kind of file that cannot carry one.
        0x800B0100 | 0x800B0001 | 0x800B0003 if in_catalog(path) => Signature::Catalog,
        0x800B0100 | 0x800B0001 | 0x800B0003 => Signature::Unsigned,
        0x80096010 => Signature::Broken("The file has been changed since it was signed"),
        0x800B010C => Signature::Broken("The certificate it was signed with has been withdrawn"),
        0x800B0101 => Signature::Broken("The certificate it was signed with has expired"),
        0x800B0109 => Signature::Broken("Signed with a certificate this PC does not trust"),
        0x800B0111 => Signature::Broken("This PC has been told not to trust the signer"),
        _ => Signature::Unknown,
    }
}

// The name on the certificate of whoever signed the file.
unsafe fn publisher(state: HANDLE) -> Option<String> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
            return None;
        }
        let certificate = (*(*signer).pasCertChain).pCert;
        let mut name = [0u16; 256];
        let length = CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name),
        );
        (length > 1).then(|| clean(&String::from_utf16_lossy(&name[..length as usize - 1])).0)
    }
}

pub fn signature_card(path: Option<&Path>) -> Finding {
    let started = Instant::now();
    let found = path.map(signature);
    let (status, summary, details, note) = match &found {
        None => (
            Status::Limited,
            "Not checked",
            Vec::new(),
            Some("Only a file picked with Choose file can have its signature checked."),
        ),
        Some(Signature::Signed(publisher)) => (
            Status::Ok,
            "Signed, and unchanged since",
            vec![detail(
                "Signed by",
                publisher
                    .clone()
                    .unwrap_or_else(|| "Name not available".to_string()),
            )],
            Some(
                "A signature shows who signed the file and that it has not changed. It does not show that the program is harmless.",
            ),
        ),
        Some(Signature::Catalog) => (
            Status::Ok,
            "Listed by Windows",
            vec![detail("Signed by", "A Windows catalog")],
            None,
        ),
        Some(Signature::Unsigned) => (
            Status::Warning,
            "Not signed",
            Vec::new(),
            Some(
                "Some genuine small programs are not signed, but nothing shows who made this one.",
            ),
        ),
        Some(Signature::Broken(reason)) => (Status::Risk, *reason, Vec::new(), None),
        Some(Signature::Unknown) => (
            Status::Limited,
            "Could not be checked",
            Vec::new(),
            Some("Windows could not check this signature without going online."),
        ),
    };
    card(
        "signature",
        "Signature",
        status,
        summary,
        "A signature tells you who published a file and whether it was altered.",
        matches!(status, Status::Risk | Status::Warning)
            .then_some("Only run it if you got it from the maker's own website."),
        details,
        note.map(str::to_string),
        Step::new(
            "Checked the signature",
            "Asked Windows whether the file is signed and unchanged",
            "WinVerifyTrust with local information only, without going online",
            summary.to_string(),
            started,
        ),
    )
}

// The note Windows keeps beside a downloaded file.
pub struct Origin {
    pub internet: bool,
    pub addresses: Vec<(&'static str, String)>,
}

pub fn parse_origin(text: &str) -> Origin {
    let value = |name: &str| {
        text.lines()
            .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='))
            .map(str::trim)
    };
    let internet = matches!(value("ZoneId"), Some("3" | "4"));
    let addresses = [
        ("Downloaded from", "HostUrl"),
        ("Page it came from", "ReferrerUrl"),
    ]
    .into_iter()
    .filter_map(|(label, name)| {
        let address = value(name)?;
        address
            .starts_with("http")
            .then(|| (label, address.to_string()))
    })
    .collect();
    Origin {
        internet,
        addresses,
    }
}

fn origin(path: &Path) -> Option<Origin> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let mut text = Vec::new();
    File::open(PathBuf::from(stream))
        .ok()?
        .take(16_384)
        .read_to_end(&mut text)
        .ok()?;
    Some(parse_origin(&String::from_utf8_lossy(&text)))
}

pub fn origin_card(path: &Path, inside: &mut Inside) -> Finding {
    let started = Instant::now();
    let found = origin(path);
    let (summary, details) = match &found {
        None => ("Windows recorded no download source", Vec::new()),
        Some(origin) => {
            for (_, address) in &origin.addresses {
                inside.link(address);
            }
            (
                if origin.internet {
                    "From the internet"
                } else {
                    "Marked by Windows"
                },
                origin
                    .addresses
                    .iter()
                    .map(|(label, address)| detail(label, clean(&hidden_secrets(address)).0))
                    .collect(),
            )
        }
    };
    card(
        "origin",
        "Where it came from",
        Status::Info,
        summary,
        "Knowing where a file came from helps decide whether to trust it.",
        None,
        details,
        None,
        Step::new(
            "Looked for a download source",
            "Read the note Windows keeps on downloaded files",
            "Read the file's Zone.Identifier stream",
            summary.to_string(),
            started,
        ),
    )
}

// The Windows "Save as" picker. It returns nothing if closed. With `replace`, Windows asks before
// an existing file is chosen. Without it, the caller refuses existing files itself.
pub fn save_as(
    owner: isize,
    name: &str,
    extension: Option<&str>,
    replace: bool,
) -> Result<Option<PathBuf>, String> {
    use windows::Win32::UI::Shell::{FOS_OVERWRITEPROMPT, FileSaveDialog, IFileSaveDialog};

    // COM is started and stopped on this thread, and the returned text is freed.
    unsafe {
        let started = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let chosen = (|| {
            let dialog: IFileSaveDialog =
                CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
            let mut options =
                dialog.GetOptions()? | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR | FOS_DONTADDTORECENT;
            if replace {
                options |= FOS_OVERWRITEPROMPT;
            } else {
                options &= !FOS_OVERWRITEPROMPT;
            }
            dialog.SetOptions(options)?;
            dialog.SetFileName(&HSTRING::from(name))?;
            if let Some(extension) = extension {
                dialog.SetDefaultExtension(&HSTRING::from(extension))?;
            }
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
        chosen.map_err(|_| "Tenax could not open the file picker.".to_string())
    }
}

// The Windows file picker. It returns nothing if the user closes it. A shortcut is returned as
// itself, not as the file it points to.
pub fn choose(owner: isize) -> Result<Option<PathBuf>, String> {
    let failed = |_| "Tenax could not open the file picker.".to_string();
    // COM is started and stopped on this thread, and the returned text is freed.
    unsafe {
        let started = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let chosen = (|| {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetOptions(
                dialog.GetOptions()?
                    | FOS_FORCEFILESYSTEM
                    | FOS_NOCHANGEDIR
                    | FOS_DONTADDTORECENT
                    | FOS_NODEREFERENCELINKS,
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
