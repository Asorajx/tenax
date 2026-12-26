// Lists what runs by itself: Run keys, Startup folders, automatic services and scheduled tasks.
// Read-only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, IPersistFile, STGM_READ,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RRF_NOEXPAND, RRF_RT_ANY, RegCloseKey,
    RegEnumKeyExW, RegEnumValueW, RegGetValueW, RegOpenKeyExW,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ENUM_HIDDEN, TASK_TRIGGER_BOOT,
    TASK_TRIGGER_DAILY, TASK_TRIGGER_EVENT, TASK_TRIGGER_LOGON, TASK_TRIGGER_MONTHLY,
    TASK_TRIGGER_MONTHLYDOW, TASK_TRIGGER_TIME, TASK_TRIGGER_TYPE2, TASK_TRIGGER_WEEKLY,
    TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{BSTR, Interface, PCWSTR, PWSTR};

use super::findings::{is_unquoted, split_command};
use super::{Kind, Raw};
use crate::connections::{Signed, reader::signed};
use crate::finding::{Step, count_of};
use crate::permissions::{broad_writers, reader::access};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn text(wide: &[u16]) -> String {
    let end = wide
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

// Fills in %Names% the way Windows would.
fn expand(value: &str) -> String {
    let mut result = String::new();
    let mut rest = value;
    while let Some((before, after)) = rest.split_once('%') {
        result.push_str(before);
        match after.split_once('%') {
            Some((name, left)) => {
                match std::env::var(name) {
                    Ok(found) => result.push_str(&found),
                    Err(_) => result.push_str(&format!("%{name}%")),
                }
                rest = left;
            }
            None => {
                result.push('%');
                rest = after;
            }
        }
    }
    result + rest
}

// The full path of a program named in a command, or None if it cannot be placed.
fn resolve(program: &str) -> Option<String> {
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let mut program = expand(program);
    for (prefix, instead) in [
        (r"\??\", ""),
        (r"\systemroot\", "root"),
        ("system32\\", "system"),
    ] {
        if program.to_ascii_lowercase().starts_with(prefix) {
            let rest = &program[prefix.len()..];
            program = match instead {
                "root" => format!(r"{windows}\{rest}"),
                "system" => format!(r"{windows}\System32\{rest}"),
                _ => rest.to_string(),
            };
        }
    }
    if program.contains('\\') {
        return Some(program);
    }
    // A bare name, such as rundll32, is looked for where Windows keeps its own programs.
    if Path::new(&program).extension().is_none() {
        program.push_str(".exe");
    }
    [format!(r"{windows}\System32"), windows]
        .iter()
        .map(|folder| format!(r"{folder}\{program}"))
        .find(|path| Path::new(path).is_file())
}

// An open registry key that closes itself.
struct Key(HKEY);

impl Key {
    fn open(hive: HKEY, path: &str) -> Option<Key> {
        let path = wide(path);
        let mut key = HKEY::default();
        let status =
            unsafe { RegOpenKeyExW(hive, PCWSTR(path.as_ptr()), None, KEY_READ, &mut key) };
        (status == ERROR_SUCCESS).then_some(Key(key))
    }

    // The names of the values, then of the keys inside.
    fn names(&self, values: bool) -> Vec<String> {
        let mut found = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 512];
            let mut length = name.len() as u32;
            let buffer = Some(PWSTR(name.as_mut_ptr()));
            let status = unsafe {
                if values {
                    RegEnumValueW(self.0, index, buffer, &mut length, None, None, None, None)
                } else {
                    RegEnumKeyExW(self.0, index, buffer, &mut length, None, None, None, None)
                }
            };
            if status == ERROR_NO_MORE_ITEMS || status != ERROR_SUCCESS {
                break;
            }
            found.push(text(&name));
        }
        found
    }

    // A value's bytes. Text is left with its %Names% as written.
    fn bytes(&self, name: &str) -> Option<Vec<u8>> {
        let name = wide(name);
        let mut buffer = vec![0u8; 16384];
        let mut size = buffer.len() as u32;
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                PCWSTR(name.as_ptr()),
                RRF_RT_ANY | RRF_NOEXPAND,
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        buffer.truncate(size as usize);
        (status == ERROR_SUCCESS).then_some(buffer)
    }

    fn string(&self, name: &str) -> Option<String> {
        let units: Vec<u16> = self
            .bytes(name)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Some(text(&units))
    }

    fn number(&self, name: &str) -> Option<u32> {
        self.bytes(name)?
            .get(..4)?
            .try_into()
            .ok()
            .map(u32::from_le_bytes)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

// Signatures and permissions are read once per program, since many items share one.
#[derive(Default)]
struct Cache(HashMap<String, (Signed, Vec<String>, bool)>);

impl Cache {
    // Builds an item and reads what is known about its program.
    fn item(&mut self, kind: Kind, name: String, path: Option<String>) -> Raw {
        let mut raw = Raw {
            kind,
            name,
            path: path.clone(),
            arguments: String::new(),
            when: String::new(),
            runs_as: String::new(),
            enabled: true,
            signature: "unavailable",
            publisher: "Not checked".to_string(),
            missing: false,
            unquoted: false,
            writers: Vec::new(),
        };
        let Some(path) = path else { return raw };
        let (signature, writers, missing) = self
            .0
            .entry(path.to_lowercase())
            .or_insert_with(|| inspect(&path))
            .clone();
        let (word, publisher) = match signature {
            Signed::Valid(publisher) => ("signed", publisher.unwrap_or_else(|| "Signed".into())),
            Signed::Windows => ("windows", "Windows".into()),
            Signed::Unsigned => ("unsigned", "Unsigned".into()),
            Signed::Invalid(reason) => ("invalid", reason),
            Signed::Unavailable(reason) => ("unavailable", reason),
        };
        raw.signature = word;
        raw.publisher = publisher;
        raw.writers = writers;
        raw.missing = missing;
        raw
    }
}

fn inspect(path: &str) -> (Signed, Vec<String>, bool) {
    let unread = |why: &str| Signed::Unavailable(why.to_string());
    // Network places are not opened.
    if path.starts_with(r"\\") {
        return (
            unread("It is on the network, so it was not read"),
            Vec::new(),
            false,
        );
    }
    let file = Path::new(path);
    if !file.is_file() {
        return (unread("File not found"), Vec::new(), true);
    }
    let signature = signed(path);
    // The file itself, and the folder it sits in, where a file placed beside it can be loaded.
    let mut writers = Vec::new();
    for (place, folder) in [(Some(file), false), (file.parent(), true)] {
        if let Some(Ok(found)) = place.map(access) {
            writers.extend(broad_writers(&found, folder));
        }
    }
    writers.sort();
    writers.dedup();
    (signature, writers, false)
}

// =========================
// Startup Entries
// =========================

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

// Task Manager records what was switched off here. An odd first byte means off.
fn switched_off(hive: HKEY, list: &str, name: &str) -> bool {
    Key::open(hive, &format!(r"{APPROVED}\{list}"))
        .and_then(|key| key.bytes(name))
        .is_some_and(|bytes| bytes.first().is_some_and(|first| first & 1 == 1))
}

fn run_keys(cache: &mut Cache, found: &mut Vec<Raw>) {
    let wow = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    let once = format!("{RUN}Once");
    let places = [
        (HKEY_CURRENT_USER, RUN, Some("Run"), "At sign-in"),
        (HKEY_LOCAL_MACHINE, RUN, Some("Run"), "At every sign-in"),
        (HKEY_LOCAL_MACHINE, wow, Some("Run32"), "At every sign-in"),
        (HKEY_CURRENT_USER, &once, None, "Once, at the next sign-in"),
        (HKEY_LOCAL_MACHINE, &once, None, "Once, at the next sign-in"),
    ];
    for (hive, path, approved, when) in places {
        // A missing key just means nothing is listed there.
        let Some(key) = Key::open(hive, path) else {
            continue;
        };
        for name in key.names(true) {
            let Some(command) = key.string(&name) else {
                continue;
            };
            let (program, arguments) = split_command(&command);
            let mut raw = cache.item(Kind::Startup, name.clone(), resolve(program));
            raw.arguments = arguments.trim().to_string();
            raw.when = when.to_string();
            raw.enabled = !approved.is_some_and(|list| switched_off(hive, list, &name));
            found.push(raw);
        }
    }
}

// Where a shortcut points, without following or repairing it.
fn shortcut(path: &Path) -> windows::core::Result<(String, String)> {
    let name = wide(&path.display().to_string());
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.cast::<IPersistFile>()?
            .Load(PCWSTR(name.as_ptr()), STGM_READ)?;
        let mut target = [0u16; 1024];
        let mut arguments = [0u16; 1024];
        link.GetPath(&mut target, std::ptr::null_mut(), 0)?;
        link.GetArguments(&mut arguments)?;
        Ok((text(&target), text(&arguments)))
    }
}

fn startup_folders(cache: &mut Cache, found: &mut Vec<Raw>) {
    let inside = r"Microsoft\Windows\Start Menu\Programs\Startup";
    for (variable, hive, when) in [
        ("APPDATA", HKEY_CURRENT_USER, "At sign-in"),
        ("ProgramData", HKEY_LOCAL_MACHINE, "At every sign-in"),
    ] {
        let Ok(base) = std::env::var(variable) else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(PathBuf::from(base).join(inside)) else {
            continue;
        };
        for file in entries.flatten().map(|entry| entry.path()) {
            let name = file
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let is_link = file
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            let (target, arguments) = if is_link {
                shortcut(&file).unwrap_or_default()
            } else {
                (file.display().to_string(), String::new())
            };
            let path = (!target.is_empty()).then(|| expand(&target));
            let mut raw = cache.item(Kind::Startup, name.clone(), path);
            raw.arguments = arguments;
            raw.when = when.to_string();
            raw.enabled = !switched_off(hive, "StartupFolder", &name);
            found.push(raw);
        }
    }
}

// =========================
// Services
// =========================

// Services set to start by themselves. Drivers are left out.
fn services(cache: &mut Cache, found: &mut Vec<Raw>) -> bool {
    const ROOT: &str = r"SYSTEM\CurrentControlSet\Services";
    let Some(root) = Key::open(HKEY_LOCAL_MACHINE, ROOT) else {
        return false;
    };
    for name in root.names(false) {
        let Some(key) = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{ROOT}\{name}")) else {
            continue;
        };
        // 0x30 marks a program rather than a driver. A start value of 2 means automatic.
        if key.number("Type").is_none_or(|kind| kind & 0x30 == 0) || key.number("Start") != Some(2)
        {
            continue;
        }
        let Some(command) = key.string("ImagePath") else {
            continue;
        };
        let (program, arguments) = split_command(&command);
        // Some names are references into a file, such as @file.dll,-12, so the short one is used.
        let shown = key
            .string("DisplayName")
            .filter(|label| !label.is_empty() && !label.starts_with('@'))
            .unwrap_or_else(|| name.clone());
        let mut raw = cache.item(Kind::Service, shown, resolve(program));
        raw.arguments = arguments.trim().to_string();
        raw.when = "Automatically".to_string();
        raw.runs_as = key
            .string("ObjectName")
            .unwrap_or_else(|| "LocalSystem".to_string());
        raw.unquoted = is_unquoted(&command);
        found.push(raw);
    }
    true
}

// =========================
// Scheduled Tasks
// =========================

fn trigger_words(kind: TASK_TRIGGER_TYPE2) -> &'static str {
    match kind {
        TASK_TRIGGER_LOGON => "At sign-in",
        TASK_TRIGGER_BOOT => "At start-up",
        TASK_TRIGGER_EVENT => "On an event",
        TASK_TRIGGER_TIME
        | TASK_TRIGGER_DAILY
        | TASK_TRIGGER_WEEKLY
        | TASK_TRIGGER_MONTHLY
        | TASK_TRIGGER_MONTHLYDOW => "On a schedule",
        _ => "When something happens",
    }
}

// One folder of tasks and the folders in it. A task that cannot be read is skipped.
unsafe fn folder(
    at: &ITaskFolder,
    cache: &mut Cache,
    found: &mut Vec<Raw>,
) -> windows::core::Result<()> {
    unsafe {
        let tasks = at.GetTasks(TASK_ENUM_HIDDEN.0)?;
        for index in 1..=tasks.Count()? {
            let mut read = || -> windows::core::Result<Option<Raw>> {
                let task = tasks.get_Item(&VARIANT::from(index))?;
                let definition = task.Definition()?;

                let actions = definition.Actions()?;
                // Only actions that start a program are listed.
                let Ok(action) = actions.get_Item(1)?.cast::<IExecAction>() else {
                    return Ok(None);
                };
                let (mut program, mut arguments) = (BSTR::new(), BSTR::new());
                action.Path(&mut program)?;
                action.Arguments(&mut arguments)?;

                let triggers = definition.Triggers()?;
                let mut count = 0;
                triggers.Count(&mut count)?;
                let mut when: Vec<&str> = Vec::new();
                for number in 1..=count {
                    let mut kind = TASK_TRIGGER_TYPE2::default();
                    triggers.get_Item(number)?.Type(&mut kind)?;
                    let words = trigger_words(kind);
                    if !when.contains(&words) {
                        when.push(words);
                    }
                }

                let principal = definition.Principal()?;
                let mut user = BSTR::new();
                principal.UserId(&mut user)?;

                let program = program.to_string();
                let program = program.trim().trim_matches('"');
                let mut raw = cache.item(Kind::Task, task.Name()?.to_string(), resolve(program));
                raw.arguments = arguments.to_string();
                raw.when = if when.is_empty() {
                    "Only when asked".to_string()
                } else {
                    when.join(", ")
                };
                raw.runs_as = user.to_string();
                raw.enabled = task.Enabled()?.as_bool();
                Ok(Some(raw))
            };
            if let Ok(Some(raw)) = read() {
                found.push(raw);
            }
        }
        let inner = at.GetFolders(0)?;
        for index in 1..=inner.Count()? {
            if let Ok(next) = inner.get_Item(&VARIANT::from(index)) {
                let _ = folder(&next, cache, found);
            }
        }
        Ok(())
    }
}

fn tasks(cache: &mut Cache, found: &mut Vec<Raw>) -> windows::core::Result<()> {
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        service.Connect(&empty, &empty, &empty, &empty)?;
        folder(&service.GetFolder(&BSTR::from("\\"))?, cache, found)
    }
}

// Everything that was found, the lists that could not be read, and the steps taken.
pub fn read() -> (Vec<Raw>, Vec<String>, Vec<Step>) {
    // COM has to be started on this thread before shortcuts and tasks can be read.
    let com_started = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok();
    let mut cache = Cache::default();
    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut steps = Vec::new();

    let started = Instant::now();
    run_keys(&mut cache, &mut found);
    startup_folders(&mut cache, &mut found);
    steps.push(Step::new(
        "Read the startup entries",
        "Listed the programs set to start when someone signs in",
        "Registry Run and RunOnce keys, StartupApproved; the two Startup folders (IShellLinkW)",
        count_of(found.len(), "entry"),
        started,
    ));

    let (started, before) = (Instant::now(), found.len());
    if !services(&mut cache, &mut found) {
        missing.push("Services".to_string());
    }
    steps.push(Step::new(
        "Read the automatic services",
        "Listed the background services that start by themselves",
        "Registry HKLM\\SYSTEM\\CurrentControlSet\\Services; WinVerifyTrust (offline); GetNamedSecurityInfoW",
        count_of(found.len() - before, "service"),
        started,
    ));

    let (started, before) = (Instant::now(), found.len());
    if tasks(&mut cache, &mut found).is_err() {
        missing.push("Scheduled tasks".to_string());
    }
    steps.push(Step::new(
        "Read the scheduled tasks",
        "Listed the tasks Windows runs by itself that start a program",
        "Task Scheduler COM (ITaskService)",
        count_of(found.len() - before, "task"),
        started,
    ));

    if com_started {
        unsafe { CoUninitialize() };
    }
    (found, missing, steps)
}
