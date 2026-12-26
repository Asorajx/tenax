// Encrypt Files: locks a copy of a file with a password, and opens it again. It uses the age
// format (age-encryption.org), so other age tools can open the result. The original is never
// changed, the password is never kept and nothing is sent.

pub(crate) mod output;

use std::fs::File;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;
use serde::Serialize;

// The password work used by the official age tool: about 256 MB of memory for a moment.
const WORK_FACTOR: u8 = 18;

// The most accepted from a file, about 1 GB. A file asking for more is refused.
const MAX_WORK_FACTOR: u8 = 20;

#[derive(Serialize)]
pub struct Saved {
    // The name of the file that was written.
    pub name: String,
}

// Nothing is ever replaced, which also protects the original.
fn open(from: &Path, to: &Path) -> Result<File, String> {
    if to.try_exists().unwrap_or(true) {
        return Err(output::EXISTS.to_string());
    }
    File::open(from).map_err(|error| format!("That file could not be read. {error}"))
}

fn encrypt(from: &Path, to: &Path, password: SecretString) -> Result<(), String> {
    let mut source = open(from, to)?;
    let failed = |error: io::Error| format!("The file could not be encrypted. {error}");
    let mut recipient = age::scrypt::Recipient::new(password);
    recipient.set_work_factor(WORK_FACTOR);
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| "The file could not be encrypted.".to_string())?;
    output::write(to, |file| {
        let mut writer = encryptor.wrap_output(file).map_err(failed)?;
        io::copy(&mut source, &mut writer).map_err(failed)?;
        writer.finish().map(drop).map_err(failed)
    })
}

fn decrypt(from: &Path, to: &Path, password: SecretString) -> Result<(), String> {
    let source = BufReader::new(open(from, to)?);
    let decryptor = age::Decryptor::new(source)
        .map_err(|_| "That is not a file encrypted with age.".to_string())?;
    if !decryptor.is_scrypt() {
        return Err("That file was encrypted to a key, not a password.".to_string());
    }
    let mut identity = age::scrypt::Identity::new(password);
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|error| match error {
            age::DecryptError::ExcessiveWork { .. } => {
                "Opening that file needs more memory than Tenax allows.".to_string()
            }
            _ => "Wrong password, or the file is damaged.".to_string(),
        })?;
    output::write(to, |file| {
        // Each block is verified as it is read, so a cut or altered file stops here.
        io::copy(&mut reader, file)
            .map(drop)
            .map_err(|_| "The file is damaged or incomplete, so nothing was saved.".to_string())
    })
}

// The name offered for the new file.
fn suggested(from: &Path, locking: bool) -> String {
    let name = from
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    if locking {
        return format!("{name}.age");
    }
    let stem = name.len().checked_sub(4).filter(|&at| {
        at > 0 && name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(".age")
    });
    match stem {
        Some(at) => name[..at].to_string(),
        None => format!("decrypted-{name}"),
    }
}

// A file on this PC whose contents are already here.
#[cfg(windows)]
fn local_file(text: &str) -> Result<PathBuf, String> {
    let path = crate::permissions::reader::local_path(text)?;
    let metadata = std::fs::metadata(&path).map_err(|_| "That file could not be read.")?;
    if !metadata.is_file() {
        return Err("Choose a file. To encrypt a folder, zip it first.".to_string());
    }
    if crate::integrity::scan::online_only(&metadata) {
        return Err("That file is only online. Download it first.".to_string());
    }
    Ok(path)
}

#[cfg(windows)]
fn owner(window: &tauri::WebviewWindow) -> Result<isize, String> {
    Ok(window
        .hwnd()
        .map_err(|_| "Tenax could not open the file picker.")?
        .0 as isize)
}

// Asks where to save, then locks or opens the file. Returns nothing if the picker is closed.
#[cfg(windows)]
async fn run(
    window: tauri::WebviewWindow,
    path: String,
    password: String,
    locking: bool,
) -> Result<Option<Saved>, String> {
    let owner = owner(&window)?;
    let password = SecretString::from(password);
    tauri::async_runtime::spawn_blocking(move || {
        let from = local_file(&path)?;
        let extension = if locking { Some("age") } else { None };
        let name = suggested(&from, locking);
        let Some(to) = crate::file_check::windows::save_as(owner, &name, extension, false)? else {
            return Ok(None);
        };
        // Saving to a network place would send the file over the network.
        let folder = to.parent().map(|folder| folder.display().to_string());
        crate::permissions::reader::local_path(&folder.unwrap_or_default())?;
        if locking {
            encrypt(&from, &to, password)?;
        } else {
            decrypt(&from, &to, password)?;
        }
        Ok(Some(Saved {
            name: to.file_name().unwrap_or_default().to_string_lossy().into(),
        }))
    })
    .await
    .map_err(|_| "Tenax could not finish that.".to_string())?
}

// Called from the interface with invoke("pick_file"). Only the chosen path comes back.
#[cfg(windows)]
#[tauri::command]
pub async fn pick_file(window: tauri::WebviewWindow) -> Result<Option<String>, String> {
    let owner = owner(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        Ok(crate::file_check::windows::choose(owner)?.map(|path| path.display().to_string()))
    })
    .await
    .map_err(|_| "Tenax could not open the file picker.".to_string())?
}

#[cfg(windows)]
#[tauri::command]
pub async fn encrypt_file(
    window: tauri::WebviewWindow,
    path: String,
    password: String,
) -> Result<Option<Saved>, String> {
    if password.is_empty() {
        return Err("Enter a password.".to_string());
    }
    run(window, path, password, true).await
}

#[cfg(windows)]
#[tauri::command]
pub async fn decrypt_file(
    window: tauri::WebviewWindow,
    path: String,
    password: String,
) -> Result<Option<Saved>, String> {
    run(window, path, password, false).await
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn pick_file() -> Result<Option<String>, String> {
    Err("Encrypt Files only runs on Windows.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn encrypt_file(path: String, password: String) -> Result<Option<Saved>, String> {
    let _ = (path, password);
    Err("Encrypt Files only runs on Windows.".to_string())
}

#[cfg(not(windows))]
#[tauri::command]
pub async fn decrypt_file(path: String, password: String) -> Result<Option<Saved>, String> {
    let _ = (path, password);
    Err("Encrypt Files only runs on Windows.".to_string())
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;

    fn password(text: &str) -> SecretString {
        SecretString::from(text.to_string())
    }

    fn folder(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("tenax-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn files(root: &Path) -> usize {
        std::fs::read_dir(root).unwrap().count()
    }

    #[test]
    fn a_file_comes_back_only_with_its_password() {
        let root = folder("encrypt");
        let [plain, locked, opened, empty] =
            ["a.txt", "a.txt.age", "b.txt", "empty"].map(|name| root.join(name));
        let contents = vec![7u8; 200_000];
        std::fs::write(&plain, &contents).unwrap();

        encrypt(&plain, &locked, password("correct horse")).unwrap();
        let wrong = decrypt(&locked, &opened, password("wrong")).unwrap_err();
        assert!(!wrong.contains("wrong\""));
        assert!(!opened.exists());
        decrypt(&locked, &opened, password("correct horse")).unwrap();
        assert_eq!(std::fs::read(&opened).unwrap(), contents);
        assert_eq!(std::fs::read(&plain).unwrap(), contents);

        // Nothing that is already there is replaced, the original included.
        let before = std::fs::read(&locked).unwrap();
        for to in [&plain, &locked, &opened] {
            assert_eq!(
                encrypt(&plain, to, password("x")).unwrap_err(),
                output::EXISTS
            );
        }
        assert!(decrypt(&locked, &plain, password("correct horse")).is_err());
        assert_eq!(std::fs::read(&plain).unwrap(), contents);
        assert_eq!(std::fs::read(&locked).unwrap(), before);

        std::fs::write(&empty, "").unwrap();
        let [empty_locked, empty_opened] = ["e.age", "e"].map(|name| root.join(name));
        encrypt(&empty, &empty_locked, password("x")).unwrap();
        decrypt(&empty_locked, &empty_opened, password("x")).unwrap();
        assert!(std::fs::read(&empty_opened).unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    // Every kind of damage is refused and leaves no output file of any sort.
    #[test]
    fn a_damaged_file_leaves_nothing_behind() {
        let root = folder("damaged");
        let [plain, locked, bad, out] =
            ["p", "p.age", "bad.age", "out"].map(|name| root.join(name));
        std::fs::write(&plain, vec![3u8; 200_000]).unwrap();
        encrypt(&plain, &locked, password("x")).unwrap();
        let good = std::fs::read(&locked).unwrap();
        let header = good.windows(4).position(|part| part == b"--- ").unwrap();
        // The header, a 16 byte nonce, then blocks of 64 KB plus a 16 byte check.
        let first_block = header + good[header..].iter().position(|&b| b == b'\n').unwrap() + 17;
        let block = 65536 + 16;

        let mut damaged: Vec<Vec<u8>> = [0, 25, header + 6, first_block + 10, good.len() - 1]
            .into_iter()
            .map(|at| {
                let mut copy = good.clone();
                copy[at] ^= 1;
                copy
            })
            .collect();
        // Cut in the header, mid block, exactly between blocks and one byte short.
        for length in [
            0,
            header,
            first_block,
            first_block + block,
            good.len() - 100,
            good.len() - 1,
        ] {
            damaged.push(good[..length].to_vec());
        }
        damaged.push([good.as_slice(), b"extra"].concat());

        for (number, bytes) in damaged.iter().enumerate() {
            std::fs::write(&bad, bytes).unwrap();
            assert!(decrypt(&bad, &out, password("x")).is_err(), "case {number}");
            assert_eq!(files(&root), 3, "case {number}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_offered_name_adds_or_removes_age() {
        assert_eq!(suggested(Path::new("a.txt"), true), "a.txt.age");
        assert_eq!(suggested(Path::new("a.txt.AGE"), false), "a.txt");
        assert_eq!(suggested(Path::new("locked"), false), "decrypted-locked");
    }
}
