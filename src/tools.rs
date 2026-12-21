// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Jailed 5-tool local workspace agent with 3-layer NTFS reparse/symlink/ADS/reserved-name jail
//! and RAM-only Undo (zero disk logs, zeroed on Shred).

use crate::secure::{shred_bytes, shred_string};
use serde_json::{json, Value};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

pub const MAX_READ_BYTES: usize = 256 * 1024;
pub const MAX_UNDO_BYTES: usize = 32 * 1024 * 1024;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PermMode {
    Ask,
    Auto,
    Plan,
}

#[derive(Clone, Debug)]
pub struct UndoEntry {
    pub relative: String,
    pub path: PathBuf,
    pub existed: bool,
    pub previous: Vec<u8>,
}

impl UndoEntry {
    pub fn shred(&mut self) {
        shred_string(&mut self.relative);
        shred_bytes(&mut self.previous);
    }
}

#[derive(Default)]
pub struct RamUndoStack {
    entries: Vec<UndoEntry>,
    total_bytes: usize,
}

impl RamUndoStack {
    pub fn push(&mut self, entry: UndoEntry) {
        self.total_bytes += entry.previous.len();
        self.entries.push(entry);
        while self.total_bytes > MAX_UNDO_BYTES && self.entries.len() > 1 {
            let mut old = self.entries.remove(0);
            self.total_bytes = self.total_bytes.saturating_sub(old.previous.len());
            old.shred();
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn undo_last(&mut self) -> Result<String, String> {
        let entry = self.entries.last().ok_or_else(|| "Nothing to undo.".to_string())?;
        let rel = entry.relative.clone();
        let res = if entry.existed {
            std::fs::write(&entry.path, &entry.previous)
                .map(|_| format!("Restored {rel} from RAM undo."))
                .map_err(|e| format!("Could not restore {rel}: {e}"))
        } else {
            match std::fs::remove_file(&entry.path) {
                Ok(()) => Ok(format!("Removed newly created {rel} (RAM undo).")),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(format!("{rel} was already gone.")),
                Err(e) => Err(format!("Could not remove {rel}: {e}")),
            }
        };
        if res.is_ok() {
            if let Some(mut popped) = self.entries.pop() {
                self.total_bytes = self.total_bytes.saturating_sub(popped.previous.len());
                popped.shred();
            }
        }
        res
    }

    pub fn shred_all(&mut self) {
        for e in &mut self.entries {
            e.shred();
        }
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.total_bytes = 0;
    }
}

pub fn tool_schemas() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a UTF-8 text file inside the chosen work folder.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string", "description": "Relative path inside the work folder." } },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "list_dir",
                "description": "List files and subfolders inside a directory of the work folder (use '.' for the root).",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string", "description": "Relative directory path ('.' for root)." } },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "search_text",
                "description": "Case-insensitive literal search across text files inside a directory of the work folder.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": { "type": "string", "description": "Literal text to search for." },
                        "path": { "type": "string", "description": "Relative folder path ('.' for root)." }
                    },
                    "required": ["pattern", "path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Create or replace a UTF-8 text file inside the work folder.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Relative file path inside the work folder." },
                        "content": { "type": "string", "description": "Full text content to write." }
                    },
                    "required": ["path", "content"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "edit_file",
                "description": "Replace one exact occurrence of old_text with new_text in a UTF-8 file inside the work folder.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Relative file path inside the work folder." },
                        "old_text": { "type": "string", "description": "Exact existing text to replace." },
                        "new_text": { "type": "string", "description": "Replacement text." }
                    },
                    "required": ["path", "old_text", "new_text"]
                }
            }
        }
    ])
}

pub fn is_write_tool(name: &str) -> bool {
    matches!(name.trim(), "write_file" | "edit_file")
}

/// Unicode 15.1 Cf (format), Zl, Zp, and invisible filler/selector ranges (hardened tool jail).
const HIDDEN_RANGES: [(u32, u32); 32] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x2029),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
    (0xE0100, 0xE01EF),
    (0x00A0, 0x00A0),
    (0x3000, 0x3000),
];

fn is_hidden_char(c: char) -> bool {
    let n = c as u32;
    HIDDEN_RANGES.iter().any(|(a, b)| (*a..=*b).contains(&n))
}

fn ends_in_hard_space(part: &str) -> bool {
    part.chars()
        .next_back()
        .map_or(false, |c| matches!(c, '\u{A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'))
}

/// Windows reserved device names matched on the stem before the first dot (case-insensitive).
fn is_reserved_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_lowercase();
    if matches!(base.as_str(), "con" | "prn" | "aux" | "nul" | "conin$" | "conout$" | "clock$") {
        return true;
    }
    let mut chars = base.chars();
    let head: String = chars.by_ref().take(3).collect();
    let tail: Vec<char> = chars.collect();
    (head == "com" || head == "lpt")
        && tail.len() == 1
        && (tail[0].is_ascii_digit() || matches!(tail[0], '\u{b9}' | '\u{b2}' | '\u{b3}'))
}

fn is_reparse_point(md: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || md.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        md.file_type().is_symlink()
    }
}

/// Layer 1: Lexical validation of a relative path component (ADS, reserved names, bad chars, traversal).
fn check_lexical_part(part: &str) -> Result<(), String> {
    if part == ".." {
        return Err("Path escapes the work folder jail.".to_string());
    }
    if part.contains(':') {
        return Err("Path contains ':' (NTFS alternate data stream), which is not allowed.".to_string());
    }
    if let Some(c) = part.chars().find(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
        return Err(format!("Path contains invalid Windows character {c:?}."));
    }
    if part.ends_with('.') || part.ends_with(' ') || ends_in_hard_space(part) {
        return Err("Path component cannot end in a dot or space.".to_string());
    }
    if is_reserved_device_name(part) {
        return Err(format!("Path uses Windows reserved device name '{part}', which is not allowed."));
    }
    Ok(())
}

/// Layer 1 + Layer 2: Resolve `rel` strictly inside `root`, blocking traversal, absolute/UNC/device paths,
/// NTFS ADS, Windows reserved names, symlinks, NTFS junctions, and dangling links.
pub fn resolve_in_jail(root: &Path, rel: &str) -> Result<(PathBuf, String), String> {
    let root_md = std::fs::symlink_metadata(root).map_err(|e| format!("Invalid work folder: {e}"))?;
    if !root_md.is_dir() && !root.is_dir() {
        return Err("Work folder is not a directory.".to_string());
    }
    let canon_root = std::fs::canonicalize(root).map_err(|e| format!("Invalid work folder: {e}"))?;

    if rel.chars().any(|c| c.is_control() || is_hidden_char(c)) {
        return Err("Path contains control or hidden format characters.".to_string());
    }

    let parts: Vec<String> = if rel.trim().is_empty() || rel == "." {
        Vec::new()
    } else {
        let norm = rel.replace('/', "\\");
        if norm.starts_with("\\\\") || norm.starts_with("\\??\\") {
            return Err("UNC and device paths are not allowed.".to_string());
        }
        if norm.starts_with('\\') || Path::new(rel).is_absolute() {
            return Err("Use a path relative to the work folder, not an absolute path.".to_string());
        }
        // Catch drive-relative paths like `C:notes.txt` or `C:`
        let mut chars = norm.chars();
        if matches!((chars.next(), chars.next()), (Some(d), Some(':')) if d.is_ascii_alphabetic()) {
            return Err("Use a path relative to the work folder, not a drive path.".to_string());
        }

        let mut clean = Vec::new();
        for seg in norm.split('\\') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            check_lexical_part(seg)?;
            clean.push(seg.to_string());
        }
        clean
    };

    // Layer 2: Walk each component from `canon_root` using `symlink_metadata` (never follows links).
    // Any existing component that is a symlink or NTFS junction/reparse point is immediately rejected,
    // including dangling symlinks/junctions where `Path::exists()` would falsely return `false`.
    let mut cur = canon_root.clone();
    let mut existing_prefix = true;
    for seg in &parts {
        cur.push(seg);
        if existing_prefix {
            match std::fs::symlink_metadata(&cur) {
                Ok(md) => {
                    if is_reparse_point(&md) {
                        return Err("Path traverses a symlink or NTFS junction/reparse point, which is not allowed.".to_string());
                    }
                    let real = std::fs::canonicalize(&cur)
                        .map_err(|_| "Path could not be verified on disk (dangling or invalid link).".to_string())?;
                    if !real.starts_with(&canon_root) {
                        return Err("Path escapes the work folder jail.".to_string());
                    }
                    cur = real;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    existing_prefix = false;
                }
                Err(e) => {
                    return Err(format!("Could not verify path on disk: {e}"));
                }
            }
        }
    }

    let display = if parts.is_empty() { ".".to_string() } else { parts.join("/") };
    Ok((cur, display))
}

fn open_read_no_follow(path: &Path) -> Result<File, String> {
    let md = std::fs::symlink_metadata(path).map_err(|e| format!("{e}"))?;
    if is_reparse_point(&md) {
        return Err("symlink or NTFS reparse point is not allowed".to_string());
    }
    if md.is_dir() {
        return Err("path is a directory, not a file".to_string());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).map_err(|e| format!("{e}"))?;
    let hmd = file.metadata().map_err(|e| format!("{e}"))?;
    if is_reparse_point(&hmd) {
        return Err("symlink or NTFS reparse point is not allowed".to_string());
    }
    if hmd.is_dir() {
        return Err("path is a directory, not a file".to_string());
    }
    Ok(file)
}

fn read_bytes_no_follow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut file = open_read_no_follow(path)?;
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|e| format!("{e}"))?;
    if buf.len() > max_bytes {
        shred_bytes(&mut buf);
        return Err(format!("file exceeds {} KB limit", max_bytes / 1024));
    }
    Ok(buf)
}

fn write_bytes_no_follow(path: &Path, bytes: &[u8], existed: bool) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if !existed {
        opts.create_new(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(path).map_err(|e| format!("{e}"))?;
    let hmd = file.metadata().map_err(|e| format!("{e}"))?;
    if is_reparse_point(&hmd) {
        return Err("symlink or NTFS reparse point is not allowed".to_string());
    }
    if hmd.is_dir() {
        return Err("path is a directory, not a file".to_string());
    }
    if existed {
        file.set_len(0).map_err(|e| format!("{e}"))?;
    }
    file.write_all(bytes).map_err(|e| format!("{e}"))?;
    Ok(())
}

pub fn execute_tool(root: &Path, name: &str, args: &Value, undo: &mut RamUndoStack) -> String {
    let path_arg = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    match name.trim() {
        "read_file" => match resolve_in_jail(root, path_arg) {
            Err(e) => format!("ERROR: {e}"),
            Ok((p, rel)) => match read_bytes_no_follow(&p, MAX_READ_BYTES) {
                Err(e) => format!("ERROR reading {rel}: {e}"),
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(e) => {
                        let mut b = e.into_bytes();
                        shred_bytes(&mut b);
                        format!("ERROR: {rel} is binary, not UTF-8 text.")
                    }
                },
            },
        },
        "list_dir" => match resolve_in_jail(root, path_arg) {
            Err(e) => format!("ERROR: {e}"),
            Ok((p, rel)) => {
                match std::fs::symlink_metadata(&p) {
                    Ok(md) if is_reparse_point(&md) => {
                        return format!("ERROR listing {rel}: symlink or NTFS reparse point is not allowed.");
                    }
                    Err(e) => return format!("ERROR listing {rel}: {e}"),
                    Ok(_) => {}
                }
                match std::fs::read_dir(&p) {
                    Err(e) => format!("ERROR listing {rel}: {e}"),
                    Ok(rd) => {
                        let mut names = Vec::new();
                        for ent in rd.flatten().take(200) {
                            let ep = ent.path();
                            if let Ok(md) = std::fs::symlink_metadata(&ep) {
                                if is_reparse_point(&md) {
                                    continue;
                                }
                                let suffix = if md.is_dir() { "/" } else { "" };
                                names.push(format!("{}{suffix}", ent.file_name().to_string_lossy()));
                            }
                        }
                        names.sort();
                        if names.is_empty() {
                            format!("{rel} is empty.")
                        } else {
                            names.join("\n")
                        }
                    }
                }
            }
        },
        "search_text" => {
            let pat = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
            if pat.is_empty() {
                return "ERROR: pattern must not be empty.".to_string();
            }
            let Ok(canon_root) = std::fs::canonicalize(root) else {
                return "ERROR: Invalid work folder.".to_string();
            };
            match resolve_in_jail(root, path_arg) {
                Err(e) => format!("ERROR: {e}"),
                Ok((p, _)) => {
                    let mut hits = Vec::new();
                    search_recursive(&p, &canon_root, &pat, &mut hits, 0);
                    if hits.is_empty() {
                        "No matches found.".to_string()
                    } else {
                        hits.join("\n")
                    }
                }
            }
        }
        "write_file" => {
            let content = match args.get("content").and_then(|v| v.as_str()) {
                Some(c) => c,
                None => return "ERROR: missing content field.".to_string(),
            };
            match resolve_in_jail(root, path_arg) {
                Err(e) => format!("ERROR: {e}"),
                Ok((p, rel)) => {
                    let existed = match std::fs::symlink_metadata(&p) {
                        Ok(md) => {
                            if is_reparse_point(&md) {
                                return format!("ERROR writing {rel}: symlink or NTFS reparse point is not allowed.");
                            }
                            if md.is_dir() {
                                return format!("ERROR writing {rel}: target is a directory.");
                            }
                            true
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => false,
                        Err(e) => return format!("ERROR writing {rel}: {e}"),
                    };
                    let previous = if existed {
                        match read_bytes_no_follow(&p, MAX_UNDO_BYTES) {
                            Ok(b) => b,
                            Err(e) => return format!("ERROR backing up {rel} before write: {e}"),
                        }
                    } else {
                        Vec::new()
                    };
                    if let Some(parent) = p.parent() {
                        if let Err(e) = std::fs::create_dir_all(parent) {
                            return format!("ERROR creating parent folder for {rel}: {e}");
                        }
                    }
                    match write_bytes_no_follow(&p, content.as_bytes(), existed) {
                        Ok(()) => {
                            undo.push(UndoEntry { relative: rel.clone(), path: p, existed, previous });
                            format!("WROTE {rel} ({} bytes).", content.len())
                        }
                        Err(e) => format!("ERROR writing {rel}: {e}"),
                    }
                }
            }
        }
        "edit_file" => {
            let old_text = args.get("old_text").and_then(|v| v.as_str()).unwrap_or("");
            let new_text = args.get("new_text").and_then(|v| v.as_str()).unwrap_or("");
            if old_text.is_empty() {
                return "ERROR: old_text must not be empty.".to_string();
            }
            match resolve_in_jail(root, path_arg) {
                Err(e) => format!("ERROR: {e}"),
                Ok((p, rel)) => match read_bytes_no_follow(&p, MAX_READ_BYTES) {
                    Err(e) => format!("ERROR reading {rel}: {e}"),
                    Ok(raw) => match String::from_utf8(raw) {
                        Err(e) => {
                            let mut b = e.into_bytes();
                            shred_bytes(&mut b);
                            format!("ERROR: {rel} is binary, not UTF-8 text.")
                        }
                        Ok(cur) => {
                            let count = cur.matches(old_text).count();
                            if count == 0 {
                                return format!("ERROR: old_text not found in {rel}.");
                            }
                            if count > 1 {
                                return format!("ERROR: old_text appears {count} times in {rel}; be more specific.");
                            }
                            let previous = cur.as_bytes().to_vec();
                            let updated = cur.replacen(old_text, new_text, 1);
                            match write_bytes_no_follow(&p, updated.as_bytes(), true) {
                                Ok(()) => {
                                    undo.push(UndoEntry { relative: rel.clone(), path: p, existed: true, previous });
                                    format!("EDITED {rel} successfully.")
                                }
                                Err(e) => format!("ERROR writing {rel}: {e}"),
                            }
                        }
                    },
                },
            }
        }
        other => format!("ERROR: unknown tool '{other}'."),
    }
}

fn search_recursive(dir: &Path, canon_root: &Path, pat: &str, hits: &mut Vec<String>, depth: usize) {
    if depth > 6 || hits.len() >= 60 {
        return;
    }
    let Ok(dir_md) = std::fs::symlink_metadata(dir) else { return };
    if is_reparse_point(&dir_md) || !dir_md.is_dir() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        if hits.len() >= 60 {
            break;
        }
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if name == ".git" || name == "target" || name == "node_modules" {
            continue;
        }
        // Layer 3: Never follow symlinks or NTFS junctions during search_text.
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if is_reparse_point(&md) {
            continue;
        }
        let Ok(real) = std::fs::canonicalize(&p) else { continue };
        if !real.starts_with(canon_root) {
            continue;
        }
        if md.is_dir() {
            search_recursive(&real, canon_root, pat, hits, depth + 1);
        } else if md.is_file() && md.len() <= MAX_READ_BYTES as u64 {
            if let Ok(bytes) = read_bytes_no_follow(&real, MAX_READ_BYTES) {
                if let Ok(txt) = String::from_utf8(bytes) {
                    let rel = real.strip_prefix(canon_root).unwrap_or(&real).to_string_lossy().replace('\\', "/");
                    for (i, line) in txt.lines().enumerate() {
                        if line.to_lowercase().contains(pat) {
                            let cut: String = line.trim().chars().take(120).collect();
                            hits.push(format!("{rel}:{}: {cut}", i + 1));
                            if hits.len() >= 60 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("pb-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn jail_blocks_parent_traversal_and_absolute_paths() {
        let dir = unique_temp_dir("jail");
        assert!(resolve_in_jail(&dir, "../outside.txt").is_err());
        assert!(resolve_in_jail(&dir, "sub/../../outside.txt").is_err());
        assert!(resolve_in_jail(&dir, "C:/Windows/win.ini").is_err());
        assert!(resolve_in_jail(&dir, "C:notes.txt").is_err());
        assert!(resolve_in_jail(&dir, r"\\server\share\file.txt").is_err());
        assert!(resolve_in_jail(&dir, "notes.txt").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jail_blocks_ads_and_reserved_names() {
        let dir = unique_temp_dir("ads-reserved");
        for bad in [
            "notes.txt:hidden",
            "sub/file.txt:$DATA",
            "NUL",
            "nul.txt",
            "CON",
            "PRN",
            "AUX",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt3.dat",
            "CLOCK$",
            "sub/CON.txt",
            "trailing.",
            "trailing ",
            "bad<name>.txt",
        ] {
            assert!(resolve_in_jail(&dir, bad).is_err(), "expected jail to block {bad:?}");
        }
        assert!(resolve_in_jail(&dir, "sub/normal_file.txt").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn jail_blocks_ntfs_junction_in_search_and_dangling_junction_write() {
        let work = unique_temp_dir("jail-work");
        let outside = unique_temp_dir("jail-outside");
        std::fs::write(outside.join("secret.txt"), "TOP_SECRET_CANARY_9914").unwrap();
        std::fs::write(work.join("local.txt"), "LOCAL_OK_MARKER").unwrap();

        // Create an NTFS junction inside `work` pointing to `outside`.
        let junction = work.join("escape_link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .status()
            .expect("mklink /J failed to run");
        assert!(status.success(), "mklink /J did not succeed");

        // 1. Direct resolve through the junction must fail.
        assert!(resolve_in_jail(&work, "escape_link/secret.txt").is_err());
        assert!(resolve_in_jail(&work, "escape_link/newfile.txt").is_err());

        // 2. search_text must NOT escape through the junction into `outside`.
        let mut undo = RamUndoStack::default();
        let search_res = execute_tool(
            &work,
            "search_text",
            &json!({"pattern": "TOP_SECRET_CANARY_9914", "path": "."}),
            &mut undo,
        );
        assert_eq!(search_res, "No matches found.", "search_text escaped via junction: {search_res}");

        let local_res = execute_tool(
            &work,
            "search_text",
            &json!({"pattern": "LOCAL_OK_MARKER", "path": "."}),
            &mut undo,
        );
        assert!(local_res.contains("local.txt"), "expected local match, got: {local_res}");

        // 3. Dangling junction: remove `outside`, then attempt write_file through `escape_link`.
        std::fs::remove_dir_all(&outside).unwrap();
        let write_res = execute_tool(
            &work,
            "write_file",
            &json!({"path": "escape_link/pwned.txt", "content": "escaped"}),
            &mut undo,
        );
        assert!(write_res.starts_with("ERROR:"), "write_file must reject dangling junction, got: {write_res}");
        assert!(!outside.join("pwned.txt").exists(), "write_file created file outside jail via dangling junction");

        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&work);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn write_edit_and_ram_undo_round_trip() {
        let dir = unique_temp_dir("undo");
        let mut undo = RamUndoStack::default();

        let w = execute_tool(&dir, "write_file", &json!({"path": "a.txt", "content": "hello world"}), &mut undo);
        assert!(w.starts_with("WROTE"), "{w}");
        let e = execute_tool(&dir, "edit_file", &json!({"path": "a.txt", "old_text": "world", "new_text": "burner"}), &mut undo);
        assert!(e.starts_with("EDITED"), "{e}");
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "hello burner");

        undo.undo_last().unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "hello world");
        undo.undo_last().unwrap();
        assert!(!dir.join("a.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_undo_preserves_backup_without_popping_or_zeroing() {
        let dir = unique_temp_dir("undo-fail");
        let blocking_dir = dir.join("cannot_overwrite_dir");
        std::fs::create_dir_all(&blocking_dir).unwrap();

        let mut undo = RamUndoStack::default();
        let secret_backup = b"original important content".to_vec();
        undo.push(UndoEntry {
            relative: "cannot_overwrite_dir".to_string(),
            path: blocking_dir.clone(),
            existed: true,
            previous: secret_backup.clone(),
        });

        let err = undo.undo_last();
        assert!(err.is_err(), "expected undo into a directory path to fail");
        assert_eq!(undo.len(), 1, "failed undo must NOT pop the backup entry");
        assert_eq!(undo.entries[0].previous, secret_backup, "failed undo must NOT zero the backup bytes");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
