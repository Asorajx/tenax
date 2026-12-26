// A case is a folder holding case.db and a copy of each piece of evidence. Every action is written
// to the case's history, and each entry includes the fingerprint of the one before it, so a
// careless or partial edit shows up. There is no interface code here.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::types::Value;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
    params_from_iter,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::event;

// Marks a database as a Tenax case ("TNXC"), and the version of its tables.
const APPLICATION_ID: i32 = 0x544E_5843;
const VERSION: i32 = 2;

// The most events a case holds.
const MOST_EVENTS: usize = 500_000;

// How many events are shown at a time.
pub const PAGE: usize = 100;

pub const DATABASE: &str = "case.db";
const EVIDENCE: &str = "evidence";

// The largest file taken in as evidence.
const LIMIT: u64 = 1024 * 1024 * 1024;

const SCHEMA: &str = "
CREATE TABLE case_info (name TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, original TEXT NOT NULL, stored TEXT NOT NULL,
    size INTEGER NOT NULL, sha256 TEXT NOT NULL,
    modified INTEGER, added INTEGER NOT NULL,
    computer TEXT NOT NULL, windows TEXT NOT NULL, timezone TEXT NOT NULL, tenax TEXT NOT NULL,
    note TEXT NOT NULL, removed INTEGER
);
CREATE TABLE history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time INTEGER NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL,
    previous TEXT NOT NULL, hash TEXT NOT NULL
);
";

// What version 2 added: the events read out of a log. events is empty until a file has been read.
const UPGRADE_2: &str = "
ALTER TABLE evidence ADD COLUMN events INTEGER;
ALTER TABLE evidence ADD COLUMN first INTEGER;
ALTER TABLE evidence ADD COLUMN last INTEGER;
ALTER TABLE evidence ADD COLUMN problem TEXT;
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    evidence INTEGER NOT NULL,
    record INTEGER NOT NULL, time INTEGER NOT NULL, time_text TEXT NOT NULL,
    provider TEXT NOT NULL, code INTEGER NOT NULL, level INTEGER NOT NULL,
    channel TEXT NOT NULL, computer TEXT NOT NULL,
    user TEXT NOT NULL, target TEXT NOT NULL, address TEXT NOT NULL,
    process TEXT NOT NULL, file TEXT NOT NULL,
    summary TEXT NOT NULL, raw TEXT NOT NULL
);
CREATE INDEX events_order ON events (evidence, time, record);
CREATE INDEX events_code ON events (code);
";

// Where the evidence came from, noted when it is added.
pub struct Origin {
    pub computer: String,
    pub windows: String,
    pub timezone: String,
    pub note: String,
}

#[derive(Serialize)]
pub struct Evidence {
    pub id: i64,
    pub name: String,
    pub original: String,
    pub stored: String,
    pub size: u64,
    pub sha256: String,
    // Times are in seconds since 1970, UTC.
    pub modified: Option<i64>,
    pub added: i64,
    pub computer: String,
    pub windows: String,
    pub timezone: String,
    pub tenax: String,
    pub note: String,
    // For a log: how many events were read, the first and last time, and why any were not.
    pub events: Option<i64>,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub problem: Option<String>,
}

#[derive(Serialize)]
pub struct Row {
    pub id: i64,
    pub time: i64,
    pub code: u32,
    pub level: u8,
    pub provider: String,
    pub computer: String,
    pub summary: String,
    // The name of the evidence it came from.
    pub source: String,
}

#[derive(Serialize)]
pub struct Page {
    pub rows: Vec<Row>,
    // How many events match, on all pages.
    pub total: usize,
}

// What to look for. Anything left empty matches every event.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Filter {
    // Times in milliseconds since 1970, both included.
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub evidence: Option<i64>,
    pub code: Option<u32>,
    // Matches the account that acted or the one acted on.
    pub user: String,
    pub address: String,
    // Matches anywhere in the summary or in what was recorded.
    pub text: String,
    pub oldest_first: bool,
}

#[derive(Serialize)]
pub struct Entry {
    pub time: i64,
    pub action: String,
    pub detail: String,
    pub hash: String,
}

#[derive(Serialize)]
pub struct Case {
    pub folder: String,
    pub name: String,
    pub created: i64,
    pub evidence: Vec<Evidence>,
    pub history: Vec<Entry>,
}

#[derive(Serialize)]
pub struct Checked {
    pub id: i64,
    pub name: String,
    // "unchanged", "changed" or "missing".
    pub state: &'static str,
}

#[derive(Serialize)]
pub struct Verification {
    pub checked: Vec<Checked>,
    // Whether every history entry still matches its fingerprint and the evidence list.
    pub history_intact: bool,
    // Files in the evidence folder that the case does not list.
    pub unlisted: Vec<String>,
}

impl Verification {
    pub fn problems(&self) -> usize {
        let files = self.checked.iter().filter(|item| item.state != "unchanged");
        files.count() + self.unlisted.len() + usize::from(!self.history_intact)
    }
}

fn now() -> i64 {
    seconds(SystemTime::now()).unwrap_or(0)
}

fn seconds(time: SystemTime) -> Option<i64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs() as i64)
}

fn database(error: rusqlite::Error) -> String {
    format!("The case could not be read or saved. {error}")
}

// The fingerprint of a history entry. Writing it as a list keeps the parts from running together.
fn link(previous: &str, time: i64, action: &str, detail: &str) -> String {
    let text = serde_json::to_string(&(previous, time, action, detail)).unwrap_or_default();
    hex(Sha256::digest(text.as_bytes()).as_slice())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn record(transaction: &Transaction, action: &str, detail: &str) -> rusqlite::Result<()> {
    let previous: String = transaction
        .query_row(
            "SELECT hash FROM history ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_default();
    let time = now();
    let hash = link(&previous, time, action, detail);
    transaction.execute(
        "INSERT INTO history (time, action, detail, previous, hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![time, action, detail, previous, hash],
    )?;
    Ok(())
}

// Runs a change and its history entry together, so neither is ever saved without the other.
fn change(
    connection: &mut Connection,
    action: impl FnOnce(&Transaction) -> rusqlite::Result<()>,
) -> Result<(), String> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database)?;
    action(&transaction).map_err(database)?;
    transaction.commit().map_err(database)
}

// A name that can be used for a folder.
fn folder_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    let reserved = ["CON", "PRN", "AUX", "NUL"];
    let stem = name.split('.').next().unwrap_or_default().to_uppercase();
    let numbered = stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.ends_with(|last: char| last.is_ascii_digit());
    if name.is_empty() {
        Err("Give the case a name.".to_string())
    } else if name.chars().count() > 80 {
        Err("That name is too long. Use 80 characters or fewer.".to_string())
    } else if name.ends_with('.')
        || name
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|".contains(c))
        || reserved.contains(&stem.as_str())
        || numbered
    {
        Err("Windows does not allow that as a folder name.".to_string())
    } else {
        Ok(name)
    }
}

// Makes a new case folder inside the chosen one and returns its path.
pub fn create(parent: &Path, name: &str) -> Result<PathBuf, String> {
    let name = folder_name(name)?;
    let folder = parent.join(name);
    fs::create_dir(&folder).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => "Something with that name is already there.".to_string(),
        _ => format!("The case could not be created there. {error}"),
    })?;
    let made = (|| {
        fs::create_dir(folder.join(EVIDENCE))
            .map_err(|error| format!("The case could not be created there. {error}"))?;
        let mut connection = Connection::open(folder.join(DATABASE)).map_err(database)?;
        change(&mut connection, |transaction| {
            transaction.execute_batch(SCHEMA)?;
            transaction.execute_batch(UPGRADE_2)?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            transaction.pragma_update(None, "user_version", VERSION)?;
            transaction.execute(
                "INSERT INTO case_info (name, created) VALUES (?1, ?2)",
                params![name, now()],
            )?;
            record(transaction, "Case created", name)
        })
    })();
    if made.is_err() {
        // Only what was just made is removed: the folder did not exist a moment ago.
        let _ = fs::remove_dir_all(&folder);
    }
    made.map(|()| folder)
}

// Opens the database of an existing case, and refuses anything else.
fn connect(folder: &Path) -> Result<Connection, String> {
    let not_a_case = || "That folder is not a Tenax case.".to_string();
    let path = folder.join(DATABASE);
    if !path.is_file() {
        return Err(not_a_case());
    }
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(database)?;
    let pragma = |name| -> Result<i32, String> {
        connection
            .pragma_query_value(None, name, |row| row.get(0))
            .map_err(|_| not_a_case())
    };
    if pragma("application_id")? != APPLICATION_ID {
        return Err(not_a_case());
    }
    let version = pragma("user_version")?;
    // Events of removed evidence are overwritten, not only marked as free space.
    connection
        .pragma_update(None, "secure_delete", true)
        .map_err(database)?;
    if version > VERSION {
        return Err("That case was made by a newer version of Tenax.".to_string());
    }
    if version < 2 {
        change(&mut connection, |transaction| {
            transaction.execute_batch(UPGRADE_2)?;
            transaction.pragma_update(None, "user_version", VERSION)
        })?;
    }
    // Lets the timeline be read in order without sorting every event.
    connection
        .execute_batch("CREATE INDEX IF NOT EXISTS events_timeline ON events (time, record)")
        .map_err(database)?;
    Ok(connection)
}

fn evidence(connection: &Connection) -> rusqlite::Result<Vec<Evidence>> {
    let mut statement = connection.prepare(
        "SELECT id, name, original, stored, size, sha256, modified, added, computer, windows, \
         timezone, tenax, note, events, first, last, problem FROM evidence WHERE removed IS NULL ORDER BY id",
    )?;
    statement
        .query_map([], |row| {
            Ok(Evidence {
                id: row.get(0)?,
                name: row.get(1)?,
                original: row.get(2)?,
                stored: row.get(3)?,
                size: row.get::<_, i64>(4)? as u64,
                sha256: row.get(5)?,
                modified: row.get(6)?,
                added: row.get(7)?,
                computer: row.get(8)?,
                windows: row.get(9)?,
                timezone: row.get(10)?,
                tenax: row.get(11)?,
                note: row.get(12)?,
                events: row.get(13)?,
                first: row.get(14)?,
                last: row.get(15)?,
                problem: row.get(16)?,
            })
        })?
        .collect()
}

pub fn load(folder: &Path) -> Result<Case, String> {
    let connection = connect(folder)?;
    let (name, created) = connection
        .query_row("SELECT name, created FROM case_info", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(database)?;
    let mut statement = connection
        .prepare("SELECT time, action, detail, hash FROM history ORDER BY id DESC")
        .map_err(database)?;
    let history = statement
        .query_map([], |row| {
            Ok(Entry {
                time: row.get(0)?,
                action: row.get(1)?,
                detail: row.get(2)?,
                hash: row.get(3)?,
            })
        })
        .and_then(Iterator::collect)
        .map_err(database)?;
    Ok(Case {
        folder: folder.display().to_string(),
        name,
        created,
        evidence: evidence(&connection).map_err(database)?,
        history,
    })
}

// Reads a whole file, passing each block on, and returns its fingerprint and size.
fn read_through(from: &mut File, to: &mut impl Write) -> io::Result<(String, u64)> {
    let mut hash = Sha256::new();
    let mut size = 0;
    let mut block = vec![0; 65536];
    loop {
        let read = from.read(&mut block)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        if size > LIMIT {
            return Err(io::Error::other(
                "The file grew past 1 GB while it was read.",
            ));
        }
        hash.update(&block[..read]);
        to.write_all(&block[..read])?;
    }
    Ok((hex(hash.finalize().as_slice()), size))
}

fn fingerprint(path: &Path) -> io::Result<String> {
    Ok(read_through(&mut File::open(path)?, &mut io::sink())?.0)
}

fn read_only(path: &Path, on: bool) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(on);
    fs::set_permissions(path, permissions)
}

// The next free name in the evidence folder. The number in front keeps two files apart.
fn free_name(folder: &Path, name: &str) -> Result<(String, PathBuf), String> {
    for number in 1..100_000 {
        let stored = format!("{number}-{name}");
        let to = folder.join(EVIDENCE).join(&stored);
        if !to.try_exists().unwrap_or(true) {
            return Ok((stored, to));
        }
    }
    Err("The evidence folder could not be written to.".to_string())
}

struct Copy {
    name: String,
    original: String,
    stored: String,
    size: u64,
    sha256: String,
    modified: Option<i64>,
}

// Records a copy that is now in the evidence folder. If that fails, the copy is not kept.
fn keep(connection: &mut Connection, to: &Path, copy: Copy, origin: Origin) -> Result<i64, String> {
    let unreadable = |error: io::Error| format!("The copy could not be read. {error}");
    let mut id = 0;
    let saved = (|| {
        if fingerprint(to).map_err(unreadable)? != copy.sha256 {
            return Err("The copy did not match the file, so it was not kept.".to_string());
        }
        read_only(to, true).map_err(unreadable)?;
        change(connection, |transaction| {
            transaction.execute(
                "INSERT INTO evidence (name, original, stored, size, sha256, modified, added, \
                 computer, windows, timezone, tenax, note) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    copy.name,
                    copy.original,
                    copy.stored,
                    copy.size as i64,
                    copy.sha256,
                    copy.modified,
                    now(),
                    origin.computer,
                    origin.windows,
                    origin.timezone,
                    env!("CARGO_PKG_VERSION"),
                    origin.note.trim(),
                ],
            )?;
            id = transaction.last_insert_rowid();
            record(
                transaction,
                "Evidence added",
                &format!("{} · SHA-256 {}", copy.name, copy.sha256),
            )
        })
    })();
    if saved.is_err() {
        let _ = read_only(to, false);
        let _ = fs::remove_file(to);
    }
    saved.map(|()| id)
}

// Copies a file into the case, checks the copy and records it. The original is only read.
pub fn add(folder: &Path, from: &Path, origin: Origin) -> Result<i64, String> {
    let mut connection = connect(folder)?;
    let unreadable = |error: io::Error| format!("That file could not be read. {error}");
    let metadata = fs::metadata(from).map_err(unreadable)?;
    if !metadata.is_file() {
        return Err("Choose a file.".to_string());
    }
    if metadata.len() > LIMIT {
        return Err("That file is over 1 GB, which is more than a case takes.".to_string());
    }
    let inside = |path: &Path| path.canonicalize().map_err(unreadable);
    if inside(from)?.starts_with(inside(folder)?) {
        return Err("That file is already part of the case folder.".to_string());
    }
    let name = from
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let (stored, to) = free_name(folder, &name)?;

    let mut source = File::open(from).map_err(unreadable)?;
    let mut copied = (String::new(), 0);
    crate::encrypt::output::write(&to, |file| {
        copied = read_through(&mut source, file).map_err(unreadable)?;
        Ok(())
    })?;
    let copy = Copy {
        name,
        original: from.display().to_string(),
        stored,
        size: copied.1,
        sha256: copied.0,
        modified: metadata.modified().ok().and_then(seconds),
    };
    keep(&mut connection, &to, copy, origin)
}

// The ending of a file that is still being written by `produce`.
const COLLECTING: &str = ".collecting";

// Adds a file that `produce` writes straight into the case, such as a log exported by Windows.
pub fn collect(
    folder: &Path,
    name: &str,
    original: &str,
    origin: Origin,
    produce: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<i64, String> {
    let mut connection = connect(folder)?;
    let failed = |error: io::Error| format!("The log could not be saved. {error}");
    // Anything left by a collection that was stopped part way is cleared first.
    for entry in fs::read_dir(folder.join(EVIDENCE))
        .map_err(failed)?
        .flatten()
    {
        if entry.file_name().to_string_lossy().ends_with(COLLECTING) {
            let _ = fs::remove_file(entry.path());
        }
    }
    let (stored, to) = free_name(folder, name)?;
    let part = folder.join(EVIDENCE).join(format!("{stored}{COLLECTING}"));
    let made = (|| {
        produce(&part)?;
        let size = fs::metadata(&part).map_err(failed)?.len();
        if size > LIMIT {
            return Err("That log is over 1 GB, which is more than a case takes.".to_string());
        }
        let sha256 = fingerprint(&part).map_err(failed)?;
        fs::rename(&part, &to).map_err(failed)?;
        Ok((sha256, size))
    })();
    if made.is_err() {
        let _ = fs::remove_file(&part);
    }
    let (sha256, size) = made?;
    let copy = Copy {
        name: name.to_string(),
        original: original.to_string(),
        stored,
        size,
        sha256,
        modified: None,
    };
    keep(&mut connection, &to, copy, origin)
}

// Reads the events out of a piece of evidence. `read` passes on the XML of each event until it is
// told to stop, and says what stopped it if the whole log could not be read.
pub fn read_events(
    folder: &Path,
    id: i64,
    read: impl FnOnce(&Path, &mut dyn FnMut(&str) -> bool) -> Option<String>,
) -> Result<(), String> {
    let mut connection = connect(folder)?;
    let item = evidence(&connection)
        .map_err(database)?
        .into_iter()
        .find(|item| item.id == id)
        .ok_or("That evidence is no longer in the case.")?;
    if item.events.is_some() {
        return Ok(());
    }
    let path = stored_path(folder, &item.stored)?;
    change(&mut connection, |transaction| {
        let held: i64 =
            transaction.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        let room = MOST_EVENTS.saturating_sub(held as usize);
        let mut insert = transaction.prepare(
            "INSERT INTO events (evidence, record, time, time_text, provider, code, level, \
             channel, computer, user, target, address, process, file, summary, raw) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        )?;
        let (mut count, mut skipped, mut full) = (0, 0, false);
        let mut failed = None;
        let stopped = read(&path, &mut |raw| {
            if count >= room {
                full = true;
                return false;
            }
            let Some(found) = event::parse(raw) else {
                skipped += 1;
                return true;
            };
            let saved = insert.execute(params![
                id,
                found.record,
                found.time,
                found.time_text,
                found.provider,
                found.code,
                found.level,
                found.channel,
                found.computer,
                found.field(&["SubjectUserName", "User"]),
                found.field(&["TargetUserName"]),
                found.field(&["IpAddress"]),
                found.field(&["NewProcessName", "ProcessName"]),
                found.field(&["ImagePath", "ServiceFileName", "Path"]),
                event::summary(&found),
                raw,
            ]);
            match saved {
                Ok(_) => {
                    count += 1;
                    true
                }
                Err(error) => {
                    failed = Some(error);
                    false
                }
            }
        });
        if let Some(error) = failed {
            return Err(error);
        }
        let problem = stopped.or_else(|| {
            if full {
                Some(format!(
                    "The case is full at {MOST_EVENTS} events, so some were left out."
                ))
            } else if skipped > 0 {
                Some(format!("{skipped} entries could not be understood."))
            } else {
                None
            }
        });
        transaction.execute(
            "UPDATE evidence SET events = ?1, problem = ?2, \
             first = (SELECT MIN(time) FROM events WHERE evidence = ?3), \
             last = (SELECT MAX(time) FROM events WHERE evidence = ?3) WHERE id = ?3",
            params![count as i64, problem, id],
        )?;
        let state = if problem.is_some() {
            " · incomplete"
        } else {
            ""
        };
        record(
            transaction,
            "Events read",
            &format!("{} · {count} events{state}", item.name),
        )
    })
}

// A pattern for "contains this", with the signs that mean something to LIKE taken literally.
fn contains(text: &str) -> String {
    let text = text
        .replace('\\', r"\\")
        .replace('%', r"\%")
        .replace('_', r"\_");
    format!("%{text}%")
}

// The conditions for a filter and the values they need.
fn conditions(filter: &Filter) -> (String, Vec<Value>) {
    let mut sql = String::from("1");
    let mut values: Vec<Value> = Vec::new();
    // Every "?" in a condition stands for the value given with it.
    let mut add = |condition: &str, value: Value| {
        values.push(value);
        let place = format!("?{}", values.len());
        sql.push_str(" AND ");
        sql.push_str(&condition.replace('?', &place));
    };
    if let Some(from) = filter.from {
        add("events.time >= ?", from.into());
    }
    if let Some(to) = filter.to {
        add("events.time <= ?", to.into());
    }
    if let Some(evidence) = filter.evidence {
        add("events.evidence = ?", evidence.into());
    }
    if let Some(code) = filter.code {
        add("events.code = ?", i64::from(code).into());
    }
    let user = filter.user.trim();
    if !user.is_empty() {
        add(
            r"(events.user LIKE ? ESCAPE '\' OR events.target LIKE ? ESCAPE '\')",
            contains(user).into(),
        );
    }
    let address = filter.address.trim();
    if !address.is_empty() {
        add(
            r"events.address LIKE ? ESCAPE '\'",
            contains(address).into(),
        );
    }
    let text = filter.text.trim();
    if !text.is_empty() {
        // The XML writes these three as codes, so they are looked for that way there.
        // shortcut: reads every event's XML; add a full-text index if large cases feel slow.
        let coded = text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        values.push(contains(text).into());
        values.push(contains(&coded).into());
        sql.push_str(&format!(
            r" AND (events.summary LIKE ?{} ESCAPE '\' OR events.raw LIKE ?{} ESCAPE '\')",
            values.len() - 1,
            values.len()
        ));
    }
    (sql, values)
}

// One page of the events that match, across every log in the case.
pub fn search(folder: &Path, filter: &Filter, offset: usize) -> Result<Page, String> {
    let connection = connect(folder)?;
    let (matching, values) = conditions(filter);
    let total: i64 = connection
        .query_row(
            &format!("SELECT COUNT(*) FROM events WHERE {matching}"),
            params_from_iter(&values),
            |row| row.get(0),
        )
        .map_err(database)?;
    let order = if filter.oldest_first { "ASC" } else { "DESC" };
    let mut statement = connection
        .prepare(&format!(
            "SELECT events.id, time, code, level, provider, events.computer, summary, \
             evidence.name FROM events CROSS JOIN evidence ON evidence.id = events.evidence \
             WHERE {matching} ORDER BY time {order}, record {order}, events.id {order} \
             LIMIT {PAGE} OFFSET {offset}"
        ))
        .map_err(database)?;
    let rows = statement
        .query_map(params_from_iter(&values), |row| {
            Ok(Row {
                id: row.get(0)?,
                time: row.get(1)?,
                code: row.get(2)?,
                level: row.get(3)?,
                provider: row.get(4)?,
                computer: row.get(5)?,
                summary: row.get(6)?,
                source: row.get(7)?,
            })
        })
        .and_then(Iterator::collect)
        .map_err(database)?;
    Ok(Page {
        rows,
        total: total as usize,
    })
}

// The XML of one event, as the log had it.
pub fn raw_event(folder: &Path, id: i64) -> Result<String, String> {
    connect(folder)?
        .query_row("SELECT raw FROM events WHERE id = ?1", [id], |row| {
            row.get(0)
        })
        .optional()
        .map_err(database)?
        .ok_or_else(|| "That event is no longer in the case.".to_string())
}

// Takes a piece of evidence out of the case. `discard` removes the copy, and if it fails the
// record stays as it was.
pub fn remove(
    folder: &Path,
    id: i64,
    discard: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let mut connection = connect(folder)?;
    let item = evidence(&connection)
        .map_err(database)?
        .into_iter()
        .find(|item| item.id == id)
        .ok_or("That evidence is no longer in the case.")?;
    let path = stored_path(folder, &item.stored)?;
    if path.try_exists().unwrap_or(false) {
        read_only(&path, false)
            .map_err(|error| format!("The copy could not be removed. {error}"))?;
        discard(&path)?;
    }
    change(&mut connection, |transaction| {
        // The events came from the copy that is leaving, so they leave with it.
        transaction.execute("DELETE FROM events WHERE evidence = ?1", [id])?;
        transaction.execute(
            "UPDATE evidence SET removed = ?1 WHERE id = ?2",
            params![now(), id],
        )?;
        record(
            transaction,
            "Evidence removed",
            &format!("{} · SHA-256 {}", item.name, item.sha256),
        )
    })
}

// The stored name comes from the database, so it is only ever treated as a file name.
fn stored_path(folder: &Path, stored: &str) -> Result<PathBuf, String> {
    match Path::new(stored).file_name() {
        Some(name) if name == stored => Ok(folder.join(EVIDENCE).join(name)),
        _ => Err("The case lists a file outside its evidence folder.".to_string()),
    }
}

fn history_intact(connection: &Connection) -> rusqlite::Result<bool> {
    let mut statement = connection
        .prepare("SELECT time, action, detail, previous, hash FROM history ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut last = String::new();
    let mut added = Vec::new();
    while let Some(row) = rows.next()? {
        let (time, action, detail): (i64, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
        let (previous, hash): (String, String) = (row.get(3)?, row.get(4)?);
        if previous != last || hash != link(&previous, time, &action, &detail) {
            return Ok(false);
        }
        if action == "Evidence added" {
            added.push(detail);
        }
        last = hash;
    }
    // Each listed file must be one the history says was added, with the same fingerprint.
    Ok(evidence(connection)?
        .iter()
        .all(|item| added.contains(&format!("{} · SHA-256 {}", item.name, item.sha256))))
}

// Recalculates every fingerprint and checks the history, then records that this was done.
pub fn verify(folder: &Path) -> Result<Verification, String> {
    let mut connection = connect(folder)?;
    let items = evidence(&connection).map_err(database)?;
    let checked = items
        .iter()
        .map(|item| {
            let state = match stored_path(folder, &item.stored).map(|path| fingerprint(&path)) {
                Ok(Ok(found)) if found == item.sha256 => "unchanged",
                Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => "missing",
                _ => "changed",
            };
            Checked {
                id: item.id,
                name: item.name.clone(),
                state,
            }
        })
        .collect();
    let mut unlisted: Vec<String> = fs::read_dir(folder.join(EVIDENCE))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !items.iter().any(|item| &item.stored == name))
        .collect();
    unlisted.sort();

    let result = Verification {
        checked,
        history_intact: history_intact(&connection).map_err(database)?,
        unlisted,
    };
    let summary = format!(
        "{} checked · {} found",
        crate::finding::count_of(result.checked.len(), "file"),
        crate::finding::count_of(result.problems(), "problem"),
    );
    change(&mut connection, |transaction| {
        record(transaction, "Case verified", &summary)
    })?;
    Ok(result)
}

// =========================
// Tests
// =========================

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("tenax-case-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn origin() -> Origin {
        Origin {
            computer: "PC".into(),
            windows: "Windows 11".into(),
            timezone: "UTC".into(),
            note: " from a test ".into(),
        }
    }

    fn clear(root: &Path, case: &Path) {
        for entry in fs::read_dir(case.join(EVIDENCE)).unwrap().flatten() {
            read_only(&entry.path(), false).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    fn states(case: &Path) -> Vec<&'static str> {
        let found = verify(case).unwrap();
        found.checked.iter().map(|item| item.state).collect()
    }

    #[test]
    fn evidence_is_copied_recorded_and_checked() {
        let root = scratch("evidence");
        let original = root.join("log.txt");
        fs::write(&original, "abc").unwrap();
        let case = create(&root, "First").unwrap();

        add(&case, &original, origin()).unwrap();
        add(&case, &original, origin()).unwrap();
        let loaded = load(&case).unwrap();
        assert_eq!(loaded.name, "First");
        assert_eq!(loaded.evidence.len(), 2);
        assert_eq!(
            loaded.evidence[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(loaded.evidence[0].note, "from a test");
        assert_ne!(loaded.evidence[0].stored, loaded.evidence[1].stored);
        // The original is left alone, and the copy cannot be overwritten by accident.
        assert_eq!(fs::read_to_string(&original).unwrap(), "abc");
        let copy = case.join(EVIDENCE).join(&loaded.evidence[0].stored);
        assert!(fs::write(&copy, "xyz").is_err());
        assert_eq!(states(&case), ["unchanged", "unchanged"]);
        assert_eq!(verify(&case).unwrap().problems(), 0);

        read_only(&copy, false).unwrap();
        fs::write(&copy, "abd").unwrap();
        fs::write(case.join(EVIDENCE).join("extra.txt"), "new").unwrap();
        assert_eq!(states(&case), ["changed", "unchanged"]);
        assert_eq!(verify(&case).unwrap().unlisted, ["extra.txt"]);
        fs::remove_file(&copy).unwrap();
        assert_eq!(states(&case), ["missing", "unchanged"]);

        // A file inside the case cannot be added to it again.
        assert!(add(&case, &case.join(EVIDENCE).join("extra.txt"), origin()).is_err());
        clear(&root, &case);
    }

    #[test]
    fn edited_history_is_noticed() {
        let root = scratch("history");
        let original = root.join("a.txt");
        fs::write(&original, "a").unwrap();
        let case = create(&root, "Second").unwrap();
        add(&case, &original, origin()).unwrap();
        assert!(verify(&case).unwrap().history_intact);

        let connection = Connection::open(case.join(DATABASE)).unwrap();
        let edit = |sql: &str| connection.execute(sql, []).unwrap();
        // Changing the listed fingerprint no longer matches what was recorded.
        edit("UPDATE evidence SET sha256 = 'other'");
        assert!(!verify(&case).unwrap().history_intact);
        edit(
            "UPDATE evidence SET sha256 = (SELECT substr(detail, instr(detail, 'SHA-256 ') + 8) \
              FROM history WHERE action = 'Evidence added')",
        );
        assert!(verify(&case).unwrap().history_intact);
        edit("UPDATE history SET detail = 'rewritten' WHERE id = 1");
        assert!(!verify(&case).unwrap().history_intact);
        drop(connection);
        clear(&root, &case);
    }

    #[test]
    fn removing_evidence_keeps_a_record() {
        let root = scratch("remove");
        let original = root.join("a.txt");
        fs::write(&original, "a").unwrap();
        let case = create(&root, "Third").unwrap();
        add(&case, &original, origin()).unwrap();
        let id = load(&case).unwrap().evidence[0].id;

        // A copy that cannot be removed leaves the case as it was.
        assert!(remove(&case, id, |_| Err("no".into())).is_err());
        assert_eq!(load(&case).unwrap().evidence.len(), 1);
        remove(&case, id, |path| {
            fs::remove_file(path).map_err(|e| e.to_string())
        })
        .unwrap();
        let loaded = load(&case).unwrap();
        assert!(loaded.evidence.is_empty());
        assert_eq!(loaded.history[0].action, "Evidence removed");
        assert_eq!(verify(&case).unwrap().problems(), 0);
        clear(&root, &case);
    }

    #[test]
    fn events_are_read_listed_and_removed_with_their_log() {
        let root = scratch("events");
        let case = create(&root, "Logs").unwrap();
        let id = collect(&case, "System.evtx", "made up", origin(), |to| {
            fs::write(to, "log").map_err(|error| error.to_string())
        })
        .unwrap();
        let sample = super::super::event::tests::sample;
        read_events(&case, id, |_, each| {
            each(&sample(
                4625,
                "2026-01-01T00:00:00Z",
                "<Data Name='TargetUserName'>a</Data>",
            ));
            each(&sample(4624, "2026-01-02T00:00:00Z", ""));
            each("rubbish");
            None
        })
        .unwrap();
        let item = &load(&case).unwrap().evidence[0];
        assert_eq!(item.events, Some(2));
        assert_eq!(item.first, Some(1_767_225_600_000));
        assert_eq!(
            item.problem.as_deref(),
            Some("1 entries could not be understood.")
        );
        let of_log = Filter {
            evidence: Some(id),
            ..Filter::default()
        };
        let rows = search(&case, &of_log, 0).unwrap().rows;
        assert_eq!(
            rows.iter().map(|row| row.code).collect::<Vec<_>>(),
            [4624, 4625]
        );
        assert!(
            raw_event(&case, rows[0].id)
                .unwrap()
                .contains("<EventID>4624")
        );
        assert!(verify(&case).unwrap().history_intact);

        // A collection that fails leaves nothing behind.
        assert!(
            collect(&case, "Bad.evtx", "made up", origin(), |to| {
                fs::write(to, "half").unwrap();
                Err("refused".into())
            })
            .is_err()
        );
        assert_eq!(verify(&case).unwrap().problems(), 0);

        remove(&case, id, |path| {
            fs::remove_file(path).map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(search(&case, &of_log, 0).unwrap().total, 0);
        clear(&root, &case);
    }

    // Adds a made-up log holding the given events.
    fn log_of(case: &Path, name: &str, events: &[String]) -> i64 {
        let id = collect(case, name, "made up", origin(), |to| {
            fs::write(to, name).map_err(|error| error.to_string())
        })
        .unwrap();
        read_events(case, id, |_, each| {
            events.iter().for_each(|event| {
                each(event);
            });
            None
        })
        .unwrap();
        id
    }

    #[test]
    fn events_of_every_log_are_searched_together() {
        let root = scratch("search");
        let case = create(&root, "Search").unwrap();
        let sample = super::super::event::tests::sample;
        let data = |name: &str, value: &str| format!("<Data Name='{name}'>{value}</Data>");
        let first = log_of(
            &case,
            "a.evtx",
            &[
                sample(4625, "2026-01-01T00:00:00Z", &data("TargetUserName", "Sam")),
                sample(4624, "2026-01-03T00:00:00Z", &data("IpAddress", "10.0.0.5")),
            ],
        );
        log_of(
            &case,
            "b.evtx",
            &[sample(
                7045,
                "2026-01-02T00:00:00Z",
                &data("ImagePath", r"C:\x\100% a&amp;b_c.exe"),
            )],
        );
        let codes = |filter: Filter| {
            let page = search(&case, &filter, 0).unwrap();
            assert_eq!(page.total, page.rows.len());
            page.rows.iter().map(|row| row.code).collect::<Vec<_>>()
        };
        let text = |text: &str| Filter {
            text: text.into(),
            ..Filter::default()
        };
        assert_eq!(codes(Filter::default()), [4624, 7045, 4625]);
        let oldest = Filter {
            oldest_first: true,
            ..Filter::default()
        };
        assert_eq!(codes(oldest), [4625, 7045, 4624]);
        let second_day = Filter {
            from: Some(1_767_312_000_000),
            to: Some(1_767_312_000_000),
            ..Filter::default()
        };
        assert_eq!(codes(second_day), [7045]);
        let of_first = Filter {
            evidence: Some(first),
            code: Some(4625),
            ..Filter::default()
        };
        assert_eq!(codes(of_first), [4625]);
        let by_user = Filter {
            user: " sam ".into(),
            ..Filter::default()
        };
        assert_eq!(codes(by_user), [4625]);
        let by_address = Filter {
            address: "10.0.".into(),
            ..Filter::default()
        };
        assert_eq!(codes(by_address), [4624]);
        // Signs that mean something to the database are looked for as written.
        assert_eq!(codes(text("100% a&b_c")), [7045]);
        assert_eq!(codes(text(r"C:\x")), [7045]);
        assert!(codes(text("1_0%")).is_empty());
        assert!(codes(text("'); DROP TABLE events; --")).is_empty());
        assert_eq!(codes(Filter::default()).len(), 3);
        assert_eq!(search(&case, &Filter::default(), 2).unwrap().rows.len(), 1);
        clear(&root, &case);
    }

    // Times a case at its limit: cargo test --release half_a_million -- --ignored --nocapture
    #[test]
    #[ignore]
    fn half_a_million_events_can_be_searched() {
        let root = scratch("large");
        let case = create(&root, "Large").unwrap();
        let id = collect(&case, "a.evtx", "made up", origin(), |to| {
            fs::write(to, "a").map_err(|error| error.to_string())
        })
        .unwrap();
        let sample = super::super::event::tests::sample;
        let filler = "made-up value ".repeat(20);
        let started = std::time::Instant::now();
        read_events(&case, id, |_, each| {
            for number in 0..MOST_EVENTS + 1 {
                let time = format!("2026-01-{:02}T10:00:00Z", number % 28 + 1);
                let data =
                    format!("<Data Name='TargetUserName'>user{number}</Data><Data>{filler}</Data>");
                if !each(&sample(4624, &time, &data)) {
                    break;
                }
            }
            None
        })
        .unwrap();
        println!("stored in {:?}", started.elapsed());
        let size = fs::metadata(case.join(DATABASE)).unwrap().len();
        println!("database {} MB", size / 1_048_576);
        let user = Filter {
            user: "user499999".into(),
            ..Filter::default()
        };
        let text = Filter {
            text: "nothing like this".into(),
            ..Filter::default()
        };
        for (label, filter, offset) in [
            ("everything", Filter::default(), 0),
            ("last page", Filter::default(), MOST_EVENTS - PAGE),
            ("user", user, 0),
            ("text", text, 0),
        ] {
            let started = std::time::Instant::now();
            let page = search(&case, &filter, offset).unwrap();
            println!("{label}: {} found in {:?}", page.total, started.elapsed());
        }
        assert!(load(&case).unwrap().evidence[0].problem.is_some());
        clear(&root, &case);
    }

    #[test]
    fn a_case_from_the_first_version_is_upgraded() {
        let root = scratch("upgrade");
        let case = root.clone();
        fs::create_dir(case.join(EVIDENCE)).unwrap();
        let mut connection = Connection::open(case.join(DATABASE)).unwrap();
        change(&mut connection, |transaction| {
            transaction.execute_batch(SCHEMA)?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            transaction.pragma_update(None, "user_version", 1)?;
            transaction.execute("INSERT INTO case_info VALUES ('Old', 1)", [])?;
            Ok(())
        })
        .unwrap();
        drop(connection);
        assert_eq!(load(&case).unwrap().name, "Old");
        assert_eq!(load(&case).unwrap().evidence.len(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_real_cases_and_safe_names_are_accepted() {
        let root = scratch("names");
        for name in [
            "", "  ", "a/b", r"..\up", "..", "CON", "com1.txt", "ends.", "a:b",
        ] {
            assert!(create(&root, name).is_err(), "{name:?} was accepted");
        }
        create(&root, "Taken").unwrap();
        assert!(create(&root, "Taken").is_err());
        assert!(load(&root).is_err());
        fs::write(root.join(DATABASE), "not a database").unwrap();
        assert!(load(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
