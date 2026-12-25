// Works out what a file really is from what it contains, whatever it is called.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Program,
    OtherProgram,
    Shortcut,
    Zip,
    Word,
    Excel,
    PowerPoint,
    Java,
    Android,
    OldOffice,
    Pdf,
    Web,
    Svg,
    Text,
    Png,
    Jpeg,
    Gif,
    Bitmap,
    WebPicture,
    Media,
    RichText,
    Rar,
    SevenZip,
    Gzip,
    Cabinet,
    DiskImage,
    Unknown,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Program => "Windows program",
            Kind::OtherProgram => "Program for another system",
            Kind::Shortcut => "Windows shortcut",
            Kind::Zip => "ZIP file",
            Kind::Word => "Word document",
            Kind::Excel => "Excel workbook",
            Kind::PowerPoint => "PowerPoint presentation",
            Kind::Java => "Java program",
            Kind::Android => "Android app",
            Kind::OldOffice => "Older Office or installer file",
            Kind::Pdf => "PDF document",
            Kind::Web => "Web page",
            Kind::Svg => "SVG picture",
            Kind::Text => "Text",
            Kind::Png => "PNG picture",
            Kind::Jpeg => "JPEG picture",
            Kind::Gif => "GIF picture",
            Kind::Bitmap => "Bitmap picture",
            Kind::WebPicture => "WebP picture",
            Kind::Media => "Audio or video",
            Kind::RichText => "Rich text document",
            Kind::Rar => "RAR archive",
            Kind::SevenZip => "7-Zip archive",
            Kind::Gzip => "Gzip archive",
            Kind::Cabinet => "Cabinet archive",
            Kind::DiskImage => "Disk image",
            Kind::Unknown => "Unrecognised",
        }
    }

    // Whether a name with this ending is an honest one for this kind of file.
    pub fn fits(self, ending: &str) -> bool {
        let endings: &[&str] = match self {
            Kind::Program => &[
                "exe", "dll", "scr", "sys", "com", "cpl", "ocx", "efi", "mui",
            ],
            Kind::OtherProgram => &["", "elf", "so", "bin"],
            Kind::Shortcut => &["lnk"],
            Kind::Zip => &[
                "zip", "nupkg", "msix", "appx", "vsix", "xpi", "epub", "odt", "ods", "odp", "kmz",
            ],
            Kind::Word => &["docx", "docm", "dotx", "dotm"],
            Kind::Excel => &["xlsx", "xlsm", "xltx", "xltm", "xlsb"],
            Kind::PowerPoint => &["pptx", "pptm", "ppsx", "potx"],
            Kind::Java => &["jar", "war"],
            Kind::Android => &["apk"],
            Kind::OldOffice => &["doc", "xls", "ppt", "msi", "msg", "msp", "dot", "xlt"],
            Kind::Pdf => &["pdf", "ai"],
            Kind::Web => &["html", "htm", "shtml", "xhtml", "hta"],
            Kind::Svg => &["svg"],
            Kind::Png => &["png"],
            Kind::Jpeg => &["jpg", "jpeg", "jfif"],
            Kind::Gif => &["gif"],
            Kind::Bitmap => &["bmp", "dib"],
            Kind::WebPicture => &["webp"],
            Kind::Media => &[
                "mp3", "mp4", "m4a", "mov", "wav", "avi", "mkv", "webm", "ogg", "flac", "heic",
            ],
            Kind::RichText => &["rtf", "doc"],
            Kind::Rar => &["rar"],
            Kind::SevenZip => &["7z"],
            Kind::Gzip => &["gz", "tgz"],
            Kind::Cabinet => &["cab", "msu"],
            Kind::DiskImage => &["iso", "img"],
            // Text can honestly be called almost anything that is not a known binary format.
            Kind::Text => {
                return expected(ending).is_none_or(|kind| kind == Kind::Web || kind == Kind::Svg);
            }
            Kind::Unknown => return expected(ending).is_none(),
        };
        endings.contains(&ending)
    }
}

// What a file with this ending ought to contain, for the endings that have a fixed format.
pub fn expected(ending: &str) -> Option<Kind> {
    Some(match ending {
        "exe" | "dll" | "scr" => Kind::Program,
        "lnk" => Kind::Shortcut,
        "zip" => Kind::Zip,
        "docx" | "docm" => Kind::Word,
        "xlsx" | "xlsm" => Kind::Excel,
        "pptx" | "pptm" => Kind::PowerPoint,
        "jar" => Kind::Java,
        "apk" => Kind::Android,
        "doc" | "xls" | "ppt" | "msi" => Kind::OldOffice,
        "pdf" => Kind::Pdf,
        "png" => Kind::Png,
        "jpg" | "jpeg" => Kind::Jpeg,
        "gif" => Kind::Gif,
        "bmp" => Kind::Bitmap,
        "webp" => Kind::WebPicture,
        "mp3" | "mp4" | "wav" | "avi" | "mov" | "mkv" => Kind::Media,
        "rar" => Kind::Rar,
        "7z" => Kind::SevenZip,
        "gz" => Kind::Gzip,
        "cab" => Kind::Cabinet,
        "iso" => Kind::DiskImage,
        "html" | "htm" => Kind::Web,
        "svg" => Kind::Svg,
        _ => return None,
    })
}

// Which kind of document a ZIP is, from the names of the files listed in it.
fn zipped(bytes: &[u8]) -> Kind {
    let Ok(archive) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
        return Kind::Zip;
    };
    let has = |wanted: &str| {
        archive
            .file_names()
            .any(|name| name.is_ok_and(|name| name == wanted))
    };
    if has("word/document.xml") {
        Kind::Word
    } else if has("xl/workbook.xml") || has("xl/workbook.bin") {
        Kind::Excel
    } else if has("ppt/presentation.xml") {
        Kind::PowerPoint
    } else if has("AndroidManifest.xml") {
        Kind::Android
    } else if has("META-INF/MANIFEST.MF") {
        Kind::Java
    } else {
        Kind::Zip
    }
}

pub fn of(bytes: &[u8]) -> Kind {
    let starts = |signature: &[u8]| bytes.starts_with(signature);
    let at =
        |from: usize, signature: &[u8]| bytes.get(from..from + signature.len()) == Some(signature);

    if starts(b"MZ") {
        Kind::Program
    } else if starts(b"\x7fELF") || starts(&[0xCF, 0xFA, 0xED, 0xFE]) {
        Kind::OtherProgram
    } else if starts(&[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        Kind::Shortcut
    } else if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        zipped(bytes)
    } else if starts(&[0xD0, 0xCF, 0x11, 0xE0]) {
        Kind::OldOffice
    } else if bytes
        .iter()
        .take(1024)
        .collect::<Vec<_>>()
        .windows(5)
        .any(|w| w.iter().copied().eq(b"%PDF-"))
    {
        Kind::Pdf
    } else if starts(b"\x89PNG") {
        Kind::Png
    } else if starts(&[0xFF, 0xD8, 0xFF]) {
        Kind::Jpeg
    } else if starts(b"GIF8") {
        Kind::Gif
    } else if starts(b"RIFF") && at(8, b"WEBP") {
        Kind::WebPicture
    } else if starts(b"RIFF")
        || starts(b"ID3")
        || at(4, b"ftyp")
        || starts(b"OggS")
        || starts(&[0x1A, 0x45, 0xDF, 0xA3])
    {
        Kind::Media
    } else if starts(b"{\\rtf") {
        Kind::RichText
    } else if starts(b"Rar!") {
        Kind::Rar
    } else if starts(&[b'7', b'z', 0xBC, 0xAF]) {
        Kind::SevenZip
    } else if starts(&[0x1F, 0x8B]) {
        Kind::Gzip
    } else if starts(b"MSCF") {
        Kind::Cabinet
    } else if at(0x8001, b"CD001") {
        Kind::DiskImage
    } else if starts(b"BM") && bytes.iter().take(64).any(|&b| b == 0) {
        Kind::Bitmap
    } else {
        textual(bytes)
    }
}

// The start of a file as text, if it is text. UTF-16 with a byte order mark is read too.
pub fn as_text(bytes: &[u8], most: usize) -> Option<String> {
    let cut = &bytes[..bytes.len().min(most)];
    if let Some(rest) = cut.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    (!cut.contains(&0)).then(|| String::from_utf8_lossy(cut).into_owned())
}

fn textual(bytes: &[u8]) -> Kind {
    let Some(text) = as_text(bytes, 4096) else {
        return Kind::Unknown;
    };
    let start = text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .to_ascii_lowercase();
    if start.starts_with("<svg") || (start.starts_with("<?xml") && start.contains("<svg")) {
        Kind::Svg
    } else if ["<!doctype html", "<html", "<head", "<body", "<script"]
        .iter()
        .any(|tag| start.starts_with(tag))
        || start.contains("<html")
    {
        Kind::Web
    } else {
        Kind::Text
    }
}
