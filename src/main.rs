// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Passage Burner: standalone native Windows RAM-only chat client for local LLMs.
//! Zero disk writes by default, zero-on-free global allocator, capture-hidden window,
//! private clipboard excluded from Windows History/Cloud sync, multimodal Vision (paste/drop/attach),
//! live RAM shred verification, selective Keep export, and jailed folder tools with RAM-only Undo.

mod audio;
mod client;
mod clip;
mod icon;
mod md;
mod secure;
mod tools;
mod verify;

use crate::client::{ChatMessage, ImageAttachment, ModelChoice, ToolCallItem, WakeTx, WorkerEvent};
use crate::secure::{shred_bytes, shred_string, ZeroOnFree};
use crate::tools::{PermMode, RamUndoStack};
use base64::Engine as _;
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, RichText, Stroke, TextStyle};
use std::alloc::System;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOC: ZeroOnFree<System> = ZeroOnFree(System);

const MAX_ATTACH_BYTES: usize = 256 * 1024;
const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
const COL_MAX_W: f32 = 760.0;
const DEFAULT_SYSTEM_PROMPT: &str = "You are a private local assistant running on the user's own machine inside an ephemeral RAM-only burner chat. You can see images the user attaches. You cannot generate or render images directly unless a separate image tool is provided; if asked to draw or render an image, say plainly that this standalone chat is text and vision only rather than writing HTML/CSS unless code was asked for. Answer directly and concisely.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum LayoutWidth {
    Compact,
    Wide,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DictationEngine {
    Win11Neural,
    OfflineSapi,
}

#[cfg(windows)]
fn trigger_win11_voice_typing() {
    #[link(name = "user32")]
    extern "system" {
        fn keybd_event(vk: u8, scan: u8, flags: u32, extra: usize);
    }
    const VK_LWIN: u8 = 0x5B;
    const VK_H: u8 = 0x48;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(60));
        unsafe {
            keybd_event(VK_LWIN, 0, 0, 0);
            keybd_event(VK_H, 0, 0, 0);
            keybd_event(VK_H, 0, KEYEVENTF_KEYUP, 0);
            keybd_event(VK_LWIN, 0, KEYEVENTF_KEYUP, 0);
        }
    });
}

#[cfg(not(windows))]
fn trigger_win11_voice_typing() {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    General,
    Appearance,
    Models,
    Privacy,
    Shortcuts,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Popover {
    None,
    Context,
    Model,
    Perm,
}

fn paint_chevron(painter: &egui::Painter, c: egui::Pos2, up: bool, color: Color32) {
    let pts = if up {
        vec![egui::pos2(c.x - 3.5, c.y + 1.5), egui::pos2(c.x, c.y - 2.0), egui::pos2(c.x + 3.5, c.y + 1.5)]
    } else {
        vec![egui::pos2(c.x - 3.5, c.y - 1.5), egui::pos2(c.x, c.y + 2.0), egui::pos2(c.x + 3.5, c.y - 1.5)]
    };
    painter.add(egui::Shape::line(pts, Stroke::new(1.5_f32, color)));
}

fn paint_chevron_right(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let pts = vec![egui::pos2(c.x - 1.8, c.y - 3.5), egui::pos2(c.x + 2.0, c.y), egui::pos2(c.x - 1.8, c.y + 3.5)];
    painter.add(egui::Shape::line(pts, Stroke::new(1.5_f32, color)));
}

fn paint_plus(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let s = Stroke::new(1.6_f32, color);
    painter.line_segment([egui::pos2(c.x - 4.5, c.y), egui::pos2(c.x + 4.5, c.y)], s);
    painter.line_segment([egui::pos2(c.x, c.y - 4.5), egui::pos2(c.x, c.y + 4.5)], s);
}

fn paint_check(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let pts = vec![egui::pos2(c.x - 4.0, c.y + 0.3), egui::pos2(c.x - 1.2, c.y + 3.2), egui::pos2(c.x + 4.5, c.y - 3.0)];
    painter.add(egui::Shape::line(pts, Stroke::new(1.7_f32, color)));
}

fn paint_shield(painter: &egui::Painter, c: egui::Pos2, color: Color32, bang: bool) {
    let pts = vec![
        egui::pos2(c.x, c.y - 5.5),
        egui::pos2(c.x + 4.8, c.y - 3.6),
        egui::pos2(c.x + 4.2, c.y + 1.5),
        egui::pos2(c.x, c.y + 5.5),
        egui::pos2(c.x - 4.2, c.y + 1.5),
        egui::pos2(c.x - 4.8, c.y - 3.6),
        egui::pos2(c.x, c.y - 5.5),
    ];
    painter.add(egui::Shape::line(pts, Stroke::new(1.3_f32, color)));
    if bang {
        painter.line_segment([egui::pos2(c.x, c.y - 2.3), egui::pos2(c.x, c.y + 0.8)], Stroke::new(1.4_f32, color));
        painter.circle_filled(egui::pos2(c.x, c.y + 2.6), 0.9, color);
    }
}

fn paint_arrow_up(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let s = Stroke::new(2.0_f32, color);
    painter.line_segment([egui::pos2(c.x, c.y + 4.8), egui::pos2(c.x, c.y - 4.5)], s);
    let head = vec![egui::pos2(c.x - 4.0, c.y - 0.8), egui::pos2(c.x, c.y - 4.8), egui::pos2(c.x + 4.0, c.y - 0.8)];
    painter.add(egui::Shape::line(head, s));
}

fn paint_close_x(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let s = Stroke::new(1.6_f32, color);
    painter.line_segment([egui::pos2(c.x - 4.2, c.y - 4.2), egui::pos2(c.x + 4.2, c.y + 4.2)], s);
    painter.line_segment([egui::pos2(c.x + 4.2, c.y - 4.2), egui::pos2(c.x - 4.2, c.y + 4.2)], s);
}

fn paint_mic(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    let cap = egui::Rect::from_center_size(egui::pos2(c.x, c.y - 2.0), egui::vec2(5.2, 8.0));
    painter.rect_stroke(cap, CornerRadius::same(3), s, egui::StrokeKind::Inside);
    let arc = vec![
        egui::pos2(c.x - 4.5, c.y - 0.8),
        egui::pos2(c.x - 3.6, c.y + 2.4),
        egui::pos2(c.x, c.y + 3.6),
        egui::pos2(c.x + 3.6, c.y + 2.4),
        egui::pos2(c.x + 4.5, c.y - 0.8),
    ];
    painter.add(egui::Shape::line(arc, s));
    painter.line_segment([egui::pos2(c.x, c.y + 3.6), egui::pos2(c.x, c.y + 6.0)], s);
    painter.line_segment([egui::pos2(c.x - 2.6, c.y + 6.0), egui::pos2(c.x + 2.6, c.y + 6.0)], s);
}

fn paint_waveform(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let s = Stroke::new(1.9_f32, color);
    painter.line_segment([egui::pos2(c.x - 5.0, c.y - 2.2), egui::pos2(c.x - 5.0, c.y + 2.2)], s);
    painter.line_segment([egui::pos2(c.x - 1.7, c.y - 5.2), egui::pos2(c.x - 1.7, c.y + 5.2)], s);
    painter.line_segment([egui::pos2(c.x + 1.7, c.y - 3.6), egui::pos2(c.x + 1.7, c.y + 3.6)], s);
    painter.line_segment([egui::pos2(c.x + 5.0, c.y - 1.6), egui::pos2(c.x + 5.0, c.y + 1.6)], s);
}

#[cfg(windows)]
fn dictate_once_local() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let script = r#"
Add-Type -AssemblyName System.Speech
$rec = New-Object System.Speech.Recognition.SpeechRecognitionEngine
$rec.LoadGrammar((New-Object System.Speech.Recognition.DictationGrammar))
$rec.SetInputToDefaultAudioDevice()
$rec.InitialSilenceTimeout = [TimeSpan]::FromSeconds(6)
$rec.EndSilenceTimeout = [TimeSpan]::FromMilliseconds(900)
$res = $rec.Recognize([TimeSpan]::FromSeconds(14))
$rec.Dispose()
if ($res -and $res.Text) { [Console]::Out.Write($res.Text) }
"#;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Local speech engine failed to start: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        Err("Heard nothing. Check your microphone and try again.".to_string())
    } else {
        Ok(text)
    }
}

#[cfg(not(windows))]
fn dictate_once_local() -> Result<String, String> {
    Err("Local offline dictation is Windows-only in this build.".to_string())
}

#[cfg(windows)]
const TTS_STDIN_SCRIPT: &str = "Add-Type -AssemblyName System.Speech; $t = [Console]::In.ReadToEnd(); if ($t) { $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; $s.Rate = 1; $s.Speak($t); $s.Dispose() }";

#[cfg(windows)]
fn speak_local_async(mut text: String, slot: Arc<Mutex<Option<std::process::Child>>>) {
    stop_tts_slot(&slot);
    std::thread::spawn(move || {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut clean: String = text.chars().take(1200).collect();
        shred_string(&mut text);
        // Pass speech text strictly via piped stdin with a constant script so ZERO bytes
        // of private replies ever appear in process command lines.
        if let Ok(mut child) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", TTS_STDIN_SCRIPT])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            let stdin = child.stdin.take();
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(child);
            }
            if let Some(mut pipe) = stdin {
                let _ = pipe.write_all(clean.as_bytes());
            }
        }
        shred_string(&mut clean);
    });
}

#[cfg(not(windows))]
fn speak_local_async(mut text: String, _slot: Arc<Mutex<Option<std::process::Child>>>) {
    shred_string(&mut text);
}

fn stop_tts_slot(slot: &Arc<Mutex<Option<std::process::Child>>>) {
    if let Ok(mut guard) = slot.lock() {
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemeKind {
    Night,
    Dusk,
    Contrast,
}

#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    panel: Color32,
    card: Color32,
    card_raised: Color32,
    line: Color32,
    text: Color32,
    text_dim: Color32,
    btn: Color32,
    btn_hover: Color32,
    btn_active: Color32,
}

const NIGHT: Palette = Palette {
    bg: Color32::from_rgb(13, 13, 13),
    panel: Color32::from_rgb(17, 17, 17),
    card: Color32::from_rgb(21, 21, 21),
    card_raised: Color32::from_rgb(29, 29, 29),
    line: Color32::from_rgb(53, 52, 52),
    text: Color32::from_rgb(232, 238, 246),
    text_dim: Color32::from_rgb(168, 180, 198),
    btn: Color32::from_rgb(44, 43, 43),
    btn_hover: Color32::from_rgb(56, 55, 55),
    btn_active: Color32::from_rgb(68, 67, 67),
};

const DUSK: Palette = Palette {
    bg: Color32::from_rgb(18, 20, 28),
    panel: Color32::from_rgb(23, 26, 36),
    card: Color32::from_rgb(27, 31, 43),
    card_raised: Color32::from_rgb(35, 40, 56),
    line: Color32::from_rgb(60, 68, 88),
    text: Color32::from_rgb(236, 241, 249),
    text_dim: Color32::from_rgb(170, 182, 204),
    btn: Color32::from_rgb(44, 50, 68),
    btn_hover: Color32::from_rgb(56, 63, 84),
    btn_active: Color32::from_rgb(68, 76, 100),
};

const CONTRAST: Palette = Palette {
    bg: Color32::from_rgb(0, 0, 0),
    panel: Color32::from_rgb(8, 8, 8),
    card: Color32::from_rgb(12, 12, 12),
    card_raised: Color32::from_rgb(22, 22, 22),
    line: Color32::from_rgb(90, 90, 96),
    text: Color32::from_rgb(255, 255, 255),
    text_dim: Color32::from_rgb(196, 204, 218),
    btn: Color32::from_rgb(34, 34, 38),
    btn_hover: Color32::from_rgb(52, 52, 58),
    btn_active: Color32::from_rgb(70, 70, 78),
};

const ACCENTS: [(&str, Color32); 5] = [
    ("Crimson", Color32::from_rgb(235, 92, 118)),
    ("Amber", Color32::from_rgb(245, 178, 72)),
    ("Violet", Color32::from_rgb(192, 132, 252)),
    ("Teal", Color32::from_rgb(45, 212, 191)),
    ("Sky", Color32::from_rgb(96, 178, 255)),
];

const GOOD: Color32 = Color32::from_rgb(45, 212, 191);
const DANGER_FILL: Color32 = Color32::from_rgb(148, 22, 52);

#[cfg(windows)]
mod win_capture {
    #[link(name = "user32")]
    extern "system" {
        fn SetWindowDisplayAffinity(hwnd: isize, affinity: u32) -> i32;
    }
    const WDA_NONE: u32 = 0x00000000;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x00000011;

    pub fn set_capture_hidden(hwnd: isize, hidden: bool) -> bool {
        let flag = if hidden { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE };
        unsafe { SetWindowDisplayAffinity(hwnd, flag) != 0 }
    }
}

fn startup_config() -> (Option<String>, String) {
    let url = std::env::var("PASSAGE_BURNER_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut key = std::env::var("PASSAGE_BURNER_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if key.is_empty() {
        if let Ok(path) = std::env::var("PASSAGE_BURNER_KEY_FILE") {
            if let Ok(raw) = std::fs::read_to_string(path.trim()) {
                key = raw.trim().to_string();
            }
        }
    }
    (url, key)
}

#[cfg(windows)]
fn run_ps_dialog(script: &str) -> Option<PathBuf> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() { None } else { Some(PathBuf::from(path)) }
}

#[cfg(windows)]
fn pick_file_dialog() -> Option<PathBuf> {
    run_ps_dialog("Add-Type -AssemblyName System.Windows.Forms; $o = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false; Opacity=0}; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'Images & Text (*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.csv;*.txt;*.json;*.md;*.log)|*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.csv;*.txt;*.json;*.md;*.log|All files (*.*)|*.*'; if ($d.ShowDialog($o) -eq 'OK') { [Console]::Out.Write($d.FileName) }")
}

#[cfg(windows)]
fn pick_folder_dialog() -> Option<PathBuf> {
    run_ps_dialog("Add-Type -AssemblyName System.Windows.Forms; $o = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false; Opacity=0}; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = 'Select folder for local AI file tools'; if ($d.ShowDialog($o) -eq 'OK') { [Console]::Out.Write($d.SelectedPath) }")
}

#[cfg(windows)]
fn save_md_dialog() -> Option<PathBuf> {
    run_ps_dialog("Add-Type -AssemblyName System.Windows.Forms; $o = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false; Opacity=0}; $d = New-Object System.Windows.Forms.SaveFileDialog; $d.Filter = 'Markdown (*.md)|*.md|Text (*.txt)|*.txt'; $d.FileName = 'burner-kept.md'; if ($d.ShowDialog($o) -eq 'OK') { [Console]::Out.Write($d.FileName) }")
}

#[cfg(not(windows))]
fn pick_file_dialog() -> Option<PathBuf> { None }
#[cfg(not(windows))]
fn pick_folder_dialog() -> Option<PathBuf> { None }
#[cfg(not(windows))]
fn save_md_dialog() -> Option<PathBuf> { None }

fn load_system_fonts(ctx: &egui::Context) {
    let mut defs = FontDefinitions::default();
    #[cfg(windows)]
    {
        let fonts_dir = PathBuf::from(r"C:\Windows\Fonts");
        if let Ok(bytes) = std::fs::read(fonts_dir.join("segoeui.ttf")) {
            defs.font_data.insert("segoeui".to_owned(), Arc::new(FontData::from_owned(bytes)));
            defs.families.entry(FontFamily::Proportional).or_default().insert(0, "segoeui".to_owned());
        }
        if let Ok(bytes) = std::fs::read(fonts_dir.join("seguisym.ttf")) {
            defs.font_data.insert("seguisym".to_owned(), Arc::new(FontData::from_owned(bytes)));
            defs.families.entry(FontFamily::Proportional).or_default().insert(1, "seguisym".to_owned());
        }
        if let Ok(bytes) = std::fs::read(fonts_dir.join("consola.ttf")) {
            defs.font_data.insert("consola".to_owned(), Arc::new(FontData::from_owned(bytes)));
            defs.families.entry(FontFamily::Monospace).or_default().insert(0, "consola".to_owned());
        }
    }
    ctx.set_fonts(defs);
}

fn palette_for(kind: ThemeKind) -> Palette {
    match kind {
        ThemeKind::Night => NIGHT,
        ThemeKind::Dusk => DUSK,
        ThemeKind::Contrast => CONTRAST,
    }
}

fn apply_theme(ctx: &egui::Context, kind: ThemeKind, accent: Color32, text_scale: f32) {
    let p = palette_for(kind);
    ctx.options_mut(|o| o.theme_preference = egui::ThemePreference::Dark);

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(p.text);
    v.window_fill = p.bg;
    v.panel_fill = p.bg;
    v.extreme_bg_color = Color32::from_rgb(8, 8, 8);
    v.faint_bg_color = p.panel;
    v.window_stroke = Stroke::new(1.0_f32, p.line);
    v.window_corner_radius = CornerRadius::same(8);
    v.selection.bg_fill = Color32::from_rgb(3, 24, 61);
    v.selection.stroke = Stroke::new(1.0_f32, accent);

    v.widgets.noninteractive.bg_fill = p.panel;
    v.widgets.noninteractive.weak_bg_fill = p.panel;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.line);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    v.widgets.inactive.bg_fill = p.btn;
    v.widgets.inactive.weak_bg_fill = p.btn;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.inactive.corner_radius = CornerRadius::same(6);

    v.widgets.hovered.bg_fill = p.btn_hover;
    v.widgets.hovered.weak_bg_fill = p.btn_hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.line);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.hovered.corner_radius = CornerRadius::same(6);

    v.widgets.active.bg_fill = p.btn_active;
    v.widgets.active.weak_bg_fill = p.btn_active;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.active.corner_radius = CornerRadius::same(6);

    v.widgets.open.bg_fill = p.btn_active;
    v.widgets.open.weak_bg_fill = p.btn_active;
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.line);
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text);

    ctx.set_visuals_of(egui::Theme::Dark, v.clone());
    ctx.set_visuals_of(egui::Theme::Light, v.clone());
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(7.0, 5.0);
        s.spacing.button_padding = egui::vec2(9.0, 4.0);
        s.text_styles.insert(TextStyle::Body, FontId::proportional(13.5 * text_scale));
        s.text_styles.insert(TextStyle::Button, FontId::proportional(12.5 * text_scale));
        s.text_styles.insert(TextStyle::Small, FontId::proportional(11.5 * text_scale));
        s.text_styles.insert(TextStyle::Heading, FontId::proportional(18.0 * text_scale));
    });
}

fn image_mime_for_ext(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "bmp" => Some("image/bmp"),
        _ => None,
    }
}

fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else if bytes.starts_with(b"BM") {
        Some("image/bmp")
    } else {
        None
    }
}

#[cfg(windows)]
fn capture_screen_in_ram_burner(id: u64) -> Result<ImageAttachment, String> {
    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
        fn BitBlt(hdc: isize, x: i32, y: i32, cx: i32, cy: i32, hdc_src: isize, x1: i32, y1: i32, rop: u32) -> i32;
        fn GetDIBits(hdc: isize, hbm: isize, start: u32, c_lines: u32, lpv_bits: *mut u8, lpbmi: *mut BitmapInfoHeader, usage: u32) -> i32;
    }
    unsafe {
        let w = GetSystemMetrics(0);
        let h = GetSystemMetrics(1);
        if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
            return Err("Invalid screen dimensions.".to_string());
        }
        let hdc_screen = GetDC(0);
        if hdc_screen == 0 {
            return Err("Could not acquire screen DC.".to_string());
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem == 0 {
            ReleaseDC(0, hdc_screen);
            return Err("Could not create memory DC.".to_string());
        }
        let hbm = CreateCompatibleBitmap(hdc_screen, w, h);
        if hbm == 0 {
            DeleteDC(hdc_mem);
            ReleaseDC(0, hdc_screen);
            return Err("Could not create screen bitmap.".to_string());
        }
        let old = SelectObject(hdc_mem, hbm);
        let blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, 0, 0, 0x00CC_0020) != 0;
        let byte_len = (w as usize) * (h as usize) * 4;
        let mut bgra = vec![0u8; byte_len];
        let mut bmi = BitmapInfoHeader {
            bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: w,
            bi_height: -h,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            bi_size_image: byte_len as u32,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };
        let lines = if blt_ok {
            GetDIBits(hdc_mem, hbm, 0, h as u32, bgra.as_mut_ptr(), &mut bmi, 0)
        } else {
            0
        };
        SelectObject(hdc_mem, old);
        DeleteObject(hbm);
        DeleteDC(hdc_mem);
        ReleaseDC(0, hdc_screen);
        if !blt_ok || lines <= 0 {
            shred_bytes(&mut bgra);
            return Err("Screen sight BitBlt failed.".to_string());
        }
        for px in bgra.chunks_exact_mut(4) {
            px.swap(0, 2);
            px[3] = 255;
        }
        let Some(rgba) = image::RgbaImage::from_raw(w as u32, h as u32, bgra) else {
            return Err("Screen buffer mismatch.".to_string());
        };
        let dyn_img = image::DynamicImage::ImageRgba8(rgba);
        let resized = if w > 1600 || h > 1600 { dyn_img.thumbnail(1600, 1600) } else { dyn_img };
        let mut png_bytes = Vec::new();
        if let Err(e) = resized.write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png) {
            shred_bytes(&mut png_bytes);
            return Err(format!("PNG encode failed in RAM: {e}"));
        }
        let bytes = png_bytes.len();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
        shred_bytes(&mut png_bytes);
        Ok(ImageAttachment {
            id,
            name: format!("burner-sight-{id}.png"),
            mime: "image/png".to_string(),
            b64,
            bytes,
        })
    }
}

#[cfg(not(windows))]
fn capture_screen_in_ram_burner(_id: u64) -> Result<ImageAttachment, String> {
    Err("Screen sight is Windows-only.".to_string())
}

fn read_clipboard_image(id: u64) -> Result<ImageAttachment, String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
    let img = cb.get_image().map_err(|_| "No screenshot on clipboard. Copy one (Win+Shift+S) first.".to_string())?;
    let rgba = image::RgbaImage::from_raw(img.width as u32, img.height as u32, img.bytes.into_owned())
        .ok_or_else(|| "Clipboard image dimensions did not match pixel buffer.".to_string())?;
    let mut png_bytes = Vec::new();
    let mut cur = std::io::Cursor::new(&mut png_bytes);
    rgba.write_to(&mut cur, image::ImageFormat::Png)
        .map_err(|e| format!("Could not encode clipboard screenshot: {e}"))?;
    let bytes = png_bytes.len();
    if bytes == 0 || bytes > MAX_IMAGE_BYTES {
        shred_bytes(&mut png_bytes);
        return Err("Clipboard screenshot exceeds 8 MB limit.".to_string());
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    shred_bytes(&mut png_bytes);
    Ok(ImageAttachment { id, name: format!("screenshot-{id}.png"), mime: "image/png".to_string(), b64, bytes })
}

fn read_clipboard_files() -> Vec<PathBuf> {
    let Ok(mut cb) = arboard::Clipboard::new() else { return Vec::new() };
    cb.get().file_list().unwrap_or_default()
}

fn decode_preview_texture(ctx: &egui::Context, img: &ImageAttachment) -> Option<egui::TextureHandle> {
    let mut raw = base64::engine::general_purpose::STANDARD.decode(&img.b64).ok()?;
    let decoded = image::load_from_memory(&raw).ok();
    shred_bytes(&mut raw);
    let rgba = decoded?.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let mut pixels = rgba.into_raw();
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, &pixels);
    shred_bytes(&mut pixels);
    Some(ctx.load_texture(format!("burner_img_{}", img.id), color_img, egui::TextureOptions::LINEAR))
}

fn scrub_texture(tex: &mut egui::TextureHandle) {
    let [w, h] = tex.size();
    let black = egui::ColorImage::new([w.max(1), h.max(1)], Color32::BLACK);
    tex.set(black, egui::TextureOptions::NEAREST);
}

const LIGHTBOX_MIN_ZOOM: f32 = 0.25;
const LIGHTBOX_MAX_ZOOM: f32 = 8.0;

#[derive(Debug, Clone)]
struct LightboxState {
    image_id: u64,
    zoom: f32,
    pan: egui::Vec2,
    edit_open: bool,
    edit_prompt: String,
}

impl LightboxState {
    fn open(image_id: u64, edit_open: bool) -> Self {
        Self {
            image_id,
            zoom: 1.0,
            pan: egui::Vec2::ZERO,
            edit_open,
            edit_prompt: String::new(),
        }
    }

    fn clamp_zoom(zoom: f32) -> f32 {
        if zoom.is_finite() {
            zoom.clamp(LIGHTBOX_MIN_ZOOM, LIGHTBOX_MAX_ZOOM)
        } else {
            1.0
        }
    }

    fn apply_zoom_factor(&mut self, factor: f32) -> f32 {
        let old = self.zoom;
        if factor.is_finite() && factor > 0.0 {
            self.zoom = Self::clamp_zoom(self.zoom * factor);
        }
        self.zoom / old.max(f32::EPSILON)
    }

    /// Compute multiplicative zoom factor from trackpad pinch (`zoom_delta`) or mouse wheel (`scroll_delta_y`).
    /// egui folds Ctrl+scroll into `zoom_delta`, so when `zoom_delta != 1.0` we apply it without double-counting scroll.
    fn compute_zoom_factor(pinch_or_ctrl_delta: f32, wheel_delta_y: f32) -> f32 {
        if pinch_or_ctrl_delta.is_finite()
            && pinch_or_ctrl_delta > 0.0
            && (pinch_or_ctrl_delta - 1.0).abs() > 1e-4
        {
            pinch_or_ctrl_delta
        } else if wheel_delta_y.is_finite() && wheel_delta_y.abs() > 1e-4 {
            2.0_f32.powf((wheel_delta_y / 300.0).clamp(-3.0, 3.0))
        } else {
            1.0
        }
    }

    fn apply_input_zoom(
        &mut self,
        pinch_or_ctrl_delta: f32,
        wheel_delta_y: f32,
        cursor_rel_center: Option<egui::Vec2>,
    ) {
        let factor = Self::compute_zoom_factor(pinch_or_ctrl_delta, wheel_delta_y);
        if (factor - 1.0).abs() <= 1e-4 {
            return;
        }
        let applied_ratio = self.apply_zoom_factor(factor);
        if (applied_ratio - 1.0).abs() > 1e-5 {
            if let Some(rel) = cursor_rel_center {
                self.pan = rel - (rel - self.pan) * applied_ratio;
            } else {
                self.pan *= applied_ratio;
            }
        }
    }

    fn zoom_in(&mut self) {
        let ratio = self.apply_zoom_factor(1.25);
        self.pan *= ratio;
    }

    fn zoom_out(&mut self) {
        let ratio = self.apply_zoom_factor(0.8);
        self.pan *= ratio;
    }

    fn reset_fit(&mut self) {
        self.zoom = 1.0;
        self.pan = egui::Vec2::ZERO;
    }

    fn set_actual_size(&mut self, fit_scale: f32) {
        let target = if fit_scale.is_finite() && fit_scale > 0.0 {
            1.0 / fit_scale
        } else {
            1.0
        };
        self.zoom = Self::clamp_zoom(target);
        self.pan = egui::Vec2::ZERO;
    }

    fn zoom_percent(&self) -> u32 {
        (self.zoom * 100.0).round().max(1.0) as u32
    }

    fn clamp_pan(&mut self, canvas_size: egui::Vec2, draw_size: egui::Vec2) {
        let max_x = (draw_size.x * 0.5 + canvas_size.x * 0.35).max(0.0);
        let max_y = (draw_size.y * 0.5 + canvas_size.y * 0.35).max(0.0);
        self.pan.x = self.pan.x.clamp(-max_x, max_x);
        self.pan.y = self.pan.y.clamp(-max_y, max_y);
    }

    fn shred(&mut self) {
        self.image_id = 0;
        self.zoom = 1.0;
        self.pan = egui::Vec2::ZERO;
        self.edit_open = false;
        shred_string(&mut self.edit_prompt);
    }
}

impl Drop for LightboxState {
    fn drop(&mut self) {
        self.shred();
    }
}

fn shred_lightbox_slot(slot: &mut Option<LightboxState>) {
    if let Some(mut lb) = slot.take() {
        lb.shred();
    }
}

fn dictation_event_is_current(event_shred_gen: u64, current_shred_gen: u64) -> bool {
    event_shred_gen == current_shred_gen
}

fn image_edit_event_is_current(
    event_epoch: u64,
    current_epoch: u64,
    event_shred_gen: u64,
    current_shred_gen: u64,
) -> bool {
    event_epoch == current_epoch && event_shred_gen == current_shred_gen
}

fn drop_stale_image_edit(
    source_name: &mut String,
    edit_prompt: &mut String,
    strategy: &mut String,
    result: &mut Result<(String, String, usize), String>,
) {
    shred_string(source_name);
    shred_string(edit_prompt);
    shred_string(strategy);
    if let Ok((ref mut mime, ref mut b64, ref mut bytes)) = result {
        shred_string(mime);
        shred_string(b64);
        *bytes = 0;
    }
}

fn compaction_event_is_current(
    event_epoch: u64,
    current_epoch: u64,
    event_shred_gen: u64,
    current_shred_gen: u64,
    event_chat_gen: u64,
    current_chat_gen: u64,
) -> bool {
    event_epoch == current_epoch
        && event_shred_gen == current_shred_gen
        && event_chat_gen == current_chat_gen
}

#[derive(Clone)]
struct RamAttachment {
    name: String,
    text: String,
    bytes: usize,
}

impl RamAttachment {
    fn shred(&mut self) {
        shred_string(&mut self.name);
        shred_string(&mut self.text);
        self.bytes = 0;
    }
}

struct PendingWriteApproval {
    call: ToolCallItem,
    remaining: Vec<ToolCallItem>,
    summary: String,
}

struct BurnerApp {
    endpoint: String,
    startup_endpoint: String,
    api_key: String,
    whisper_url: String,
    image_server_url: String,
    models_hook: String,
    live_servers: Vec<(String, String)>,
    model_choices: Vec<ModelChoice>,
    confirm_switch_id: Option<String>,
    switching_model: bool,
    switching_label: String,
    switching_started: Option<Instant>,
    rec_stop: Option<Arc<AtomicBool>>,
    tts_slot: Arc<Mutex<Option<std::process::Child>>>,
    advanced_endpoints_open: bool,
    whisper_test_note: Option<(bool, String)>,
    image_test_note: Option<(bool, String)>,
    shred_drill_running: bool,
    shred_drill_report: Option<verify::ShredDrillReport>,
    models: Vec<String>,
    selected_model: String,
    connected: bool,
    settings_open: bool,
    settings_tab: SettingsTab,
    popover: Popover,
    popover_anchor: egui::Pos2,
    ctrl_enter_send: bool,
    expanded_thoughts: BTreeSet<usize>,
    composer_focused: bool,
    request_composer_focus: bool,
    dictating: bool,
    voice_mode: bool,
    dictation_engine: DictationEngine,
    layout_width: LayoutWidth,
    server_ctx: usize,
    ctx_override: Option<usize>,
    auto_compact: bool,
    compacting: bool,
    theme: ThemeKind,
    accent_idx: usize,
    text_scale: f32,
    temperature: f32,
    thinking: bool,
    system_prompt: String,
    idle_shred_mins: u64,
    last_activity: Instant,
    work_dir: Option<PathBuf>,
    perm_mode: PermMode,
    undo: RamUndoStack,
    pending_approval: Option<PendingWriteApproval>,
    tool_steps_this_turn: u32,
    messages: Vec<ChatMessage>,
    kept_indices: BTreeSet<usize>,
    composer: String,
    attachments: Vec<RamAttachment>,
    pending_images: Vec<ImageAttachment>,
    next_img_id: u64,
    textures: HashMap<u64, egui::TextureHandle>,
    failed_textures: BTreeSet<u64>,
    lightbox: Option<LightboxState>,
    request_lightbox_edit_focus: bool,
    editing_image: bool,
    ctrl_seen_at: Option<Instant>,
    status: String,
    streaming: bool,
    capture_hidden: bool,
    capture_applied: bool,
    epoch: u64,
    live_epoch: Arc<AtomicU64>,
    shred_gen: u64,
    live_shred_gen: Arc<AtomicU64>,
    chat_gen: u64,
    live_chat_gen: Arc<AtomicU64>,
    tx: WakeTx,
    rx: Receiver<WorkerEvent>,
}

impl BurnerApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        clip::install(&cc.egui_ctx);
        clip::set_private_mode(true);
        load_system_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, ThemeKind::Night, ACCENTS[0].1, 1.0);

        let (env_url, api_key) = startup_config();
        let initial_endpoint = env_url.clone().unwrap_or_else(|| client::DEFAULT_ENDPOINTS[0].to_string());
        let models_hook = std::env::var("PASSAGE_BURNER_MODELS_HOOK").unwrap_or_default().trim().to_string();

        let (raw_tx, rx) = mpsc::channel();
        let tx = WakeTx::new(raw_tx, cc.egui_ctx.clone());
        let tx_probe = tx.clone();
        let probe_key = api_key.clone();
        let scan_ep = env_url.clone().unwrap_or_default();
        let scan_key = api_key.clone();
        let tx_scan = tx.clone();
        std::thread::spawn(move || {
            let live = client::scan_live_servers(&scan_ep, &scan_key);
            tx_scan.send(WorkerEvent::LiveServersScanned(live));
        });
        if !models_hook.is_empty() {
            let hook_path = models_hook.clone();
            let tx_hook = tx.clone();
            std::thread::spawn(move || {
                if let Ok(raw) = client::run_models_hook(&hook_path, "list", None) {
                    if let Ok(choices) = serde_json::from_str::<Vec<ModelChoice>>(&raw) {
                        tx_hook.send(WorkerEvent::ModelChoicesLoaded(choices));
                    } else if let Ok(one) = serde_json::from_str::<ModelChoice>(&raw) {
                        tx_hook.send(WorkerEvent::ModelChoicesLoaded(vec![one]));
                    }
                }
            });
        }
        std::thread::spawn(move || {
            if let Some(ep) = env_url {
                match client::fetch_models(&ep, &probe_key) {
                    Ok(models) => {
                        let server_ctx = client::fetch_server_ctx(&ep, &probe_key);
                        tx_probe.send(WorkerEvent::ModelsLoaded { endpoint: ep, models, server_ctx, error: None });
                    }
                    Err(e) => {
                        tx_probe.send(WorkerEvent::ModelsLoaded { endpoint: ep, models: Vec::new(), server_ctx: None, error: Some(e) });
                    }
                }
            } else if let Some((ep, models)) = client::auto_detect_endpoint() {
                let server_ctx = client::fetch_server_ctx(&ep, "");
                tx_probe.send(WorkerEvent::ModelsLoaded { endpoint: ep, models, server_ctx, error: None });
            } else {
                tx_probe.send(WorkerEvent::ModelsLoaded {
                    endpoint: client::DEFAULT_ENDPOINTS[0].to_string(),
                    models: Vec::new(),
                    server_ctx: None,
                    error: Some("No local server detected on 8080, 11434, or 1234. Start Ollama, LM Studio, or llama-server and click Retry.".to_string()),
                });
            }
        });

        Self {
            endpoint: initial_endpoint.clone(),
            startup_endpoint: initial_endpoint,
            api_key,
            whisper_url: std::env::var("PASSAGE_BURNER_WHISPER_URL").unwrap_or_default().trim().to_string(),
            image_server_url: std::env::var("PASSAGE_BURNER_IMAGE_URL").unwrap_or_default().trim().to_string(),
            models_hook,
            live_servers: Vec::new(),
            model_choices: Vec::new(),
            confirm_switch_id: None,
            switching_model: false,
            switching_label: String::new(),
            switching_started: None,
            rec_stop: None,
            tts_slot: Arc::new(Mutex::new(None)),
            advanced_endpoints_open: false,
            whisper_test_note: None,
            image_test_note: None,
            shred_drill_running: false,
            shred_drill_report: None,
            models: Vec::new(),
            selected_model: String::new(),
            connected: false,
            settings_open: false,
            settings_tab: SettingsTab::General,
            popover: Popover::None,
            popover_anchor: egui::pos2(0.0, 0.0),
            ctrl_enter_send: false,
            expanded_thoughts: BTreeSet::new(),
            composer_focused: false,
            request_composer_focus: false,
            dictating: false,
            voice_mode: false,
            dictation_engine: DictationEngine::Win11Neural,
            layout_width: LayoutWidth::Wide,
            server_ctx: 32768,
            ctx_override: None,
            auto_compact: true,
            compacting: false,
            theme: ThemeKind::Night,
            accent_idx: 0,
            text_scale: 1.0,
            temperature: 0.7,
            thinking: false,
            system_prompt: DEFAULT_SYSTEM_PROMPT.to_string(),
            idle_shred_mins: 0,
            last_activity: Instant::now(),
            work_dir: None,
            perm_mode: PermMode::Ask,
            undo: RamUndoStack::default(),
            pending_approval: None,
            tool_steps_this_turn: 0,
            messages: Vec::new(),
            kept_indices: BTreeSet::new(),
            composer: String::new(),
            attachments: Vec::new(),
            pending_images: Vec::new(),
            next_img_id: 1,
            textures: HashMap::new(),
            failed_textures: BTreeSet::new(),
            lightbox: None,
            request_lightbox_edit_focus: false,
            editing_image: false,
            ctrl_seen_at: None,
            status: "Connecting to local model server...".to_string(),
            streaming: false,
            capture_hidden: true,
            capture_applied: false,
            epoch: 1,
            live_epoch: Arc::new(AtomicU64::new(1)),
            shred_gen: 1,
            live_shred_gen: Arc::new(AtomicU64::new(1)),
            chat_gen: 1,
            live_chat_gen: Arc::new(AtomicU64::new(1)),
            tx,
            rx,
        }
    }

    fn accent(&self) -> Color32 {
        ACCENTS[self.accent_idx % ACCENTS.len()].1
    }

    fn effective_system_prompt(&self) -> String {
        let base = if !self.image_server_url.trim().is_empty() {
            "You are a private local assistant running on the user's own machine inside an ephemeral RAM-only burner chat. You can see images the user attaches, and the user can also generate ephemeral images using `/imagine <prompt>`. Answer directly and concisely.".to_string()
        } else {
            self.system_prompt.clone()
        };
        if let Some(dir) = &self.work_dir {
            let shown = dir.to_string_lossy().replace('\\', "/");
            format!(
                "You are an agent with jailed workspace tools. Use a tool when needed; otherwise answer plainly. The tools read and write files inside `{shown}`; use relative paths and `.` for the root.\n\n{base}"
            )
        } else {
            base
        }
    }

    fn bump_chat_gen(&mut self) {
        self.chat_gen = self.chat_gen.wrapping_add(1);
        self.live_chat_gen.store(self.chat_gen, Ordering::SeqCst);
        self.compacting = false;
    }

    fn scrub_and_clear_textures(&mut self) {
        for (_, tex) in self.textures.iter_mut() {
            scrub_texture(tex);
        }
        self.textures.clear();
        self.failed_textures.clear();
    }

    fn open_lightbox(&mut self, image_id: u64, edit_open: bool) {
        self.popover = Popover::None;
        if let Some(lb) = &mut self.lightbox {
            if lb.image_id == image_id {
                if edit_open {
                    lb.edit_open = true;
                    self.request_lightbox_edit_focus = true;
                }
                return;
            }
        }
        shred_lightbox_slot(&mut self.lightbox);
        self.lightbox = Some(LightboxState::open(image_id, edit_open));
        self.request_lightbox_edit_focus = edit_open;
    }

    fn close_lightbox(&mut self) {
        shred_lightbox_slot(&mut self.lightbox);
        self.request_lightbox_edit_focus = false;
    }

    fn find_image_by_id(&self, id: u64) -> Option<&ImageAttachment> {
        if let Some(img) = self.pending_images.iter().find(|img| img.id == id) {
            return Some(img);
        }
        for msg in &self.messages {
            if let Some(img) = msg.images.iter().find(|img| img.id == id) {
                return Some(img);
            }
        }
        None
    }

    fn start_image_edit_in_ram(&mut self) {
        if self.editing_image {
            return;
        }
        let Some((image_id, prompt)) = self
            .lightbox
            .as_ref()
            .map(|lb| (lb.image_id, lb.edit_prompt.trim().to_string()))
        else {
            return;
        };
        if prompt.is_empty() {
            self.status = "Type an edit instruction first (e.g. \"more glow, darker background\").".to_string();
            return;
        }
        if self.image_server_url.trim().is_empty() {
            self.status = "No local Image Server configured (Settings -> Models & Server -> Advanced). Your edit instruction was kept.".to_string();
            return;
        }
        let Some(src) = self.find_image_by_id(image_id).cloned() else {
            self.close_lightbox();
            self.status = "Source image is no longer in RAM.".to_string();
            return;
        };

        self.editing_image = true;
        self.last_activity = Instant::now();
        self.status = format!("Editing {} in RAM (zero disk)... press SHRED to cancel & wipe.", src.name);

        let img_url = self.image_server_url.clone();
        let chat_url = self.endpoint.clone();
        let chat_key = self.api_key.clone();
        let chat_model = self.selected_model.clone();
        let epoch = self.epoch;
        let live_epoch = self.live_epoch.clone();
        let shred_gen = self.shred_gen;
        let live_shred_gen = self.live_shred_gen.clone();
        let tx = self.tx.clone();
        let source_name = src.name;
        let source_mime = src.mime;
        let source_b64 = src.b64;

        std::thread::spawn(move || {
            client::edit_image_ram(
                img_url,
                chat_url,
                chat_key,
                chat_model,
                source_name,
                source_mime,
                source_b64,
                prompt,
                epoch,
                live_epoch,
                shred_gen,
                live_shred_gen,
                tx,
            );
        });
    }

    fn test_optional_endpoint(&mut self, kind: &str, url: String) {
        let kind_owned = kind.to_string();
        let key = client::key_for_endpoint(&url, &self.endpoint, &self.api_key).to_string();
        let tx = self.tx.clone();
        if kind == "whisper" {
            self.whisper_test_note = Some((true, "Testing...".to_string()));
        } else {
            self.image_test_note = Some((true, "Testing...".to_string()));
        }
        std::thread::spawn(move || {
            let (ok, detail) = client::probe_optional_endpoint(&url, &key);
            tx.send(WorkerEvent::EndpointTested { kind: kind_owned, ok, detail });
        });
    }

    fn trigger_shred_drill(&mut self) {
        if self.shred_drill_running {
            return;
        }
        self.shred_drill_running = true;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let rep = verify::run_live_shred_drill();
            tx.send(WorkerEvent::ShredDrillDone(rep));
        });
    }

    fn auto_detect_now(&mut self) {
        let key = self.api_key.clone();
        let configured_ep = self.endpoint.clone();
        let startup_ep = self.startup_endpoint.clone();
        let tx = self.tx.clone();
        self.status = "Scanning for local AI servers (8080, 11434, 1234)...".to_string();
        std::thread::spawn(move || {
            let live = client::scan_live_servers(&configured_ep, &key);
            let first = live.first().map(|(_, u)| u.clone());
            tx.send(WorkerEvent::LiveServersScanned(live));
            if let Some(ep) = first {
                let scoped_key = client::key_for_endpoint(&ep, &configured_ep, &key);
                match client::fetch_models(&ep, scoped_key) {
                    Ok(models) => {
                        let server_ctx = client::fetch_server_ctx(&ep, scoped_key);
                        tx.send(WorkerEvent::ModelsLoaded { endpoint: ep, models, server_ctx, error: None });
                    }
                    Err(e) => {
                        tx.send(WorkerEvent::ModelsLoaded { endpoint: ep, models: Vec::new(), server_ctx: None, error: Some(e) });
                    }
                }
            } else {
                tx.send(WorkerEvent::ModelsLoaded {
                    endpoint: startup_ep,
                    models: Vec::new(),
                    server_ctx: None,
                    error: Some("No local server detected on 8080, 11434, or 1234. Start Ollama, LM Studio, or llama-server and click Retry.".to_string()),
                });
            }
        });
    }

    fn scan_servers(&mut self) {
        let ep = self.endpoint.clone();
        let key = self.api_key.clone();
        let tx = self.tx.clone();
        self.status = "Scanning for reachable local servers...".to_string();
        std::thread::spawn(move || {
            let live = client::scan_live_servers(&ep, &key);
            tx.send(WorkerEvent::LiveServersScanned(live));
        });
    }

    fn request_model_switch(&mut self, id: String, label: String) {
        if self.switching_model || self.models_hook.is_empty() {
            return;
        }
        if self.confirm_switch_id.as_deref() != Some(id.as_str()) {
            self.confirm_switch_id = Some(id);
            self.status = format!("Click again to load {label} (restarts server).");
            return;
        }
        self.confirm_switch_id = None;
        self.switching_model = true;
        self.switching_label = label.clone();
        self.switching_started = Some(Instant::now());
        self.popover = Popover::None;
        self.status = format!("Switching server model to {label}... this takes 25-115s.");
        let hook = self.models_hook.clone();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let result = client::run_models_hook(&hook, "switch", Some(&id));
            tx.send(WorkerEvent::ModelSwitched { id, result });
        });
    }

    fn refresh_models(&mut self) {
        let ep = self.endpoint.clone();
        let key = self.api_key.clone();
        let tx = self.tx.clone();
        self.status = format!("Checking {ep}...");
        std::thread::spawn(move || match client::fetch_models(&ep, &key) {
            Ok(models) => {
                let server_ctx = client::fetch_server_ctx(&ep, &key);
                tx.send(WorkerEvent::ModelsLoaded { endpoint: ep, models, server_ctx, error: None });
            }
            Err(e) => {
                tx.send(WorkerEvent::ModelsLoaded { endpoint: ep, models: Vec::new(), server_ctx: None, error: Some(e) });
            }
        });
    }

    fn effective_ctx_limit(&self) -> usize {
        self.ctx_override.unwrap_or(self.server_ctx).max(4096)
    }

    fn col_width(&self, avail: f32) -> f32 {
        match self.layout_width {
            LayoutWidth::Compact => avail.min(COL_MAX_W),
            LayoutWidth::Wide => avail.min(980.0),
            LayoutWidth::Full => (avail - 8.0).max(320.0),
        }
    }

    fn start_compaction(&mut self) {
        if self.streaming || self.compacting || self.messages.len() < 2 {
            return;
        }
        self.compacting = true;
        self.last_activity = Instant::now();
        self.status = "Compacting older messages in RAM to free up context...".to_string();
        let history = self.messages.clone();
        let ep = self.endpoint.clone();
        let key = self.api_key.clone();
        let model = self.selected_model.clone();
        let ctx_limit = self.effective_ctx_limit();
        let epoch = self.epoch;
        let live = self.live_epoch.clone();
        let shred_gen = self.shred_gen;
        let live_shred = self.live_shred_gen.clone();
        let chat_gen = self.chat_gen;
        let live_chat = self.live_chat_gen.clone();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            client::compact_history(
                ep,
                key,
                model,
                history,
                ctx_limit,
                epoch,
                live,
                shred_gen,
                live_shred,
                chat_gen,
                live_chat,
                tx,
            );
        });
    }

    fn attach_path(&mut self, path: &Path) {
        self.last_activity = Instant::now();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                self.status = format!("Could not inspect {name}: {e}");
                return;
            }
        };
        let file_len = meta.len();
        if let Some(_ext_mime) = image_mime_for_ext(path) {
            if file_len == 0 || file_len > MAX_IMAGE_BYTES as u64 {
                self.status = format!("{name} must be between 1 byte and 8 MB.");
                return;
            }
            match std::fs::read(path) {
                Ok(mut raw) => {
                    let bytes = raw.len();
                    if bytes == 0 || bytes > MAX_IMAGE_BYTES {
                        shred_bytes(&mut raw);
                        self.status = format!("{name} must be between 1 byte and 8 MB.");
                        return;
                    }
                    let Some(mime) = sniff_image_mime(&raw) else {
                        shred_bytes(&mut raw);
                        self.status = format!("{name} is not a valid PNG, JPEG, GIF, or BMP image.");
                        return;
                    };
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
                    shred_bytes(&mut raw);
                    let id = self.next_img_id;
                    self.next_img_id += 1;
                    self.pending_images.push(ImageAttachment { id, name: name.clone(), mime: mime.to_string(), b64, bytes });
                    self.status = format!("Attached image {name} ({} KB) in RAM only. Zeroed on Shred.", (bytes + 1023) / 1024);
                }
                Err(e) => self.status = format!("Could not read image {name}: {e}"),
            }
            return;
        }

        if file_len == 0 {
            self.status = format!("Skipped empty file: {name}");
            return;
        }
        if file_len > MAX_ATTACH_BYTES as u64 {
            self.status = format!("{name} is larger than 256 KB ({file_len} bytes). Trim or split the file first.");
            return;
        }

        match std::fs::read(path) {
            Ok(mut raw) => {
                let bytes = raw.len();
                if bytes == 0 {
                    shred_bytes(&mut raw);
                    self.status = format!("Skipped empty file: {name}");
                    return;
                }
                if bytes > MAX_ATTACH_BYTES {
                    shred_bytes(&mut raw);
                    self.status = format!("{name} is larger than 256 KB ({bytes} bytes). Trim or split the file first.");
                    return;
                }
                match String::from_utf8(raw) {
                    Ok(text) => {
                        self.attachments.push(RamAttachment { name: name.clone(), text, bytes });
                        self.status = format!("Loaded {name} ({bytes} bytes) into RAM only. Zeroed on Shred.");
                    }
                    Err(err) => {
                        let mut bad = err.into_bytes();
                        shred_bytes(&mut bad);
                        self.status = format!("{name} is binary, not UTF-8 text or a supported image (PNG/JPG/BMP).");
                    }
                }
            }
            Err(e) => self.status = format!("Could not read {name}: {e}"),
        }
    }

    fn paste_image_if_present(&mut self, quiet: bool) -> bool {
        let id = self.next_img_id;
        match read_clipboard_image(id) {
            Ok(img) => {
                self.next_img_id += 1;
                let kb = (img.bytes + 1023) / 1024;
                self.pending_images.push(img);
                self.last_activity = Instant::now();
                self.status = format!("Pasted screenshot ({kb} KB) into RAM only. Zeroed on Shred.");
                return true;
            }
            Err(err) => {
                let files = read_clipboard_files();
                if !files.is_empty() {
                    for f in files {
                        self.attach_path(&f);
                    }
                    return true;
                }
                if !quiet {
                    self.status = err;
                }
            }
        }
        false
    }

    fn ensure_preview_textures(&mut self, ctx: &egui::Context) {
        let mut missing: Vec<ImageAttachment> = Vec::new();
        for img in &self.pending_images {
            if !self.textures.contains_key(&img.id) && !self.failed_textures.contains(&img.id) {
                missing.push(img.clone());
            }
        }
        for msg in &self.messages {
            for img in &msg.images {
                if !self.textures.contains_key(&img.id) && !self.failed_textures.contains(&img.id) {
                    missing.push(img.clone());
                }
            }
        }
        for mut img in missing {
            if let Some(tex) = decode_preview_texture(ctx, &img) {
                self.textures.insert(img.id, tex);
            } else {
                self.failed_textures.insert(img.id);
            }
            img.shred();
        }
    }

    fn start_stream_from_history(&mut self) {
        self.last_activity = Instant::now();
        self.messages.push(ChatMessage::text("assistant", String::new()));
        self.streaming = true;
        self.status = "Streaming from local server...".to_string();

        let history = self.messages[..self.messages.len() - 1].to_vec();
        let ep = self.endpoint.clone();
        let key = self.api_key.clone();
        let model = self.selected_model.clone();
        let sys = self.effective_system_prompt();
        let tools_json = if self.work_dir.is_some() { Some(tools::tool_schemas()) } else { None };
        let temp = if self.work_dir.is_some() { self.temperature.min(0.25) } else { self.temperature };
        let think = self.thinking;
        let num_ctx = self.ctx_override;
        let epoch = self.epoch;
        let live = self.live_epoch.clone();
        let tx = self.tx.clone();

        std::thread::spawn(move || {
            client::stream_chat(ep, key, model, sys, temp, think, tools_json, num_ctx, history, epoch, live, tx);
        });
    }

    fn send_message(&mut self) {
        if self.streaming || self.pending_approval.is_some() {
            return;
        }
        if self.switching_model {
            let secs = self.switching_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
            self.status = format!("Hold on - loading {} on server ({secs}s). Your message is safe in the box.", self.switching_label);
            return;
        }
        let user_text = self.composer.trim().to_string();
        if user_text.is_empty() && self.attachments.is_empty() && self.pending_images.is_empty() {
            return;
        }
        if !self.connected && !user_text.starts_with("/imagine ") {
            self.status = "Not connected to a local AI server yet - start Ollama / LM Studio or open Server Settings. Your draft was kept.".to_string();
            self.auto_detect_now();
            return;
        }

        stop_tts_slot(&self.tts_slot);

        // Optional local Image Server endpoint: `/imagine <prompt>` (or natural draw/generate asks when configured)
        let natural_img_prompt = if !self.image_server_url.trim().is_empty() && self.pending_images.is_empty() && self.attachments.is_empty() {
            let low = user_text.to_ascii_lowercase();
            ["draw ", "generate an image of ", "generate image of ", "render an image of ", "make a picture of "]
                .iter()
                .find_map(|p| if low.starts_with(p) { Some(user_text.clone()) } else { None })
        } else {
            None
        };
        if let Some(prompt) = user_text
            .strip_prefix("/imagine ")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(natural_img_prompt)
        {
            if self.image_server_url.trim().is_empty() {
                self.status = "No local Image Server configured (optional under Settings -> Models & Server -> Advanced). Your draft was kept.".to_string();
                return;
            }
            shred_string(&mut self.composer);
            self.bump_chat_gen();
            self.messages.push(ChatMessage::text("user", user_text));
            self.streaming = true;
            self.last_activity = Instant::now();
            self.status = "Generating ephemeral image in RAM...".to_string();
            let img_url = self.image_server_url.clone();
            let key = client::key_for_endpoint(&img_url, &self.endpoint, &self.api_key).to_string();
            let epoch = self.epoch;
            let live = self.live_epoch.clone();
            let shred_gen = self.shred_gen;
            let live_shred = self.live_shred_gen.clone();
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                client::generate_image_ram(img_url, key, prompt, epoch, live, shred_gen, live_shred, tx);
            });
            return;
        }

        let mut combined = String::new();
        for att in &mut self.attachments {
            combined.push_str(&format!("[Attached file: {} ({} bytes)]\n{}\n[/Attached file]\n\n", att.name, att.bytes, att.text));
            att.shred();
        }
        self.attachments.clear();
        combined.push_str(&user_text);
        shred_string(&mut self.composer);

        self.bump_chat_gen();
        let mut msg = ChatMessage::text("user", combined);
        msg.images = std::mem::take(&mut self.pending_images);
        self.messages.push(msg);
        self.tool_steps_this_turn = 0;
        self.start_stream_from_history();
    }

    fn regenerate_last(&mut self) {
        if self.streaming || self.pending_approval.is_some() {
            return;
        }
        self.bump_chat_gen();
        if let Some(mut last) = self.messages.pop() {
            if last.role == "assistant" {
                last.shred();
            } else {
                self.messages.push(last);
            }
        }
        if self.messages.iter().any(|m| m.role == "user") {
            self.tool_steps_this_turn = 0;
            self.start_stream_from_history();
        }
    }

    fn process_tool_calls(&mut self, mut calls: Vec<ToolCallItem>) {
        let Some(root) = self.work_dir.clone() else { return };
        if self.tool_steps_this_turn >= 8 {
            self.status = "Tool step limit (8) reached for this turn.".to_string();
            return;
        }
        if calls.is_empty() {
            return;
        }
        let first = calls.remove(0);
        let parsed: serde_json::Value = serde_json::from_str(&first.arguments).unwrap_or_else(|_| serde_json::json!({}));

        if tools::is_write_tool(&first.name) {
            match self.perm_mode {
                PermMode::Plan => {
                    self.record_tool_result(&first.id, "NOT WRITTEN. Plan mode is read-only. Describe the edit instead.".to_string());
                    self.continue_after_tool(calls);
                    return;
                }
                PermMode::Ask => {
                    let target = parsed.get("path").and_then(|v| v.as_str()).unwrap_or("?");
                    let summary = format!("{} -> {}", first.name, target);
                    self.status = format!("Waiting for approval: {summary}");
                    self.pending_approval = Some(PendingWriteApproval { call: first, remaining: calls, summary });
                    return;
                }
                PermMode::Auto => {}
            }
        }

        let result = tools::execute_tool(&root, &first.name, &parsed, &mut self.undo);
        self.record_tool_result(&first.id, result);
        self.continue_after_tool(calls);
    }

    fn resolve_approval(&mut self, allow: bool) {
        let Some(pending) = self.pending_approval.take() else { return };
        let Some(root) = self.work_dir.clone() else { return };
        let parsed: serde_json::Value = serde_json::from_str(&pending.call.arguments).unwrap_or_else(|_| serde_json::json!({}));
        let result = if allow {
            tools::execute_tool(&root, &pending.call.name, &parsed, &mut self.undo)
        } else {
            "NOT WRITTEN. The user declined this file change. Tell the user it was not written.".to_string()
        };
        self.record_tool_result(&pending.call.id, result);
        self.continue_after_tool(pending.remaining);
    }

    fn record_tool_result(&mut self, call_id: &str, result: String) {
        self.bump_chat_gen();
        self.tool_steps_this_turn += 1;
        let mut msg = ChatMessage::text("tool", result);
        msg.tool_call_id = Some(call_id.to_string());
        self.messages.push(msg);
    }

    fn continue_after_tool(&mut self, remaining: Vec<ToolCallItem>) {
        if !remaining.is_empty() {
            self.process_tool_calls(remaining);
        } else {
            self.start_stream_from_history();
        }
    }

    fn save_selected_markdown(&mut self) {
        if self.kept_indices.is_empty() {
            self.status = "Tick Keep on at least one message first.".to_string();
            return;
        }
        let Some(dest) = save_md_dialog() else { return };
        let mut out = String::from("# Kept Burner Notes\n\n");
        for &idx in &self.kept_indices {
            if let Some(m) = self.messages.get(idx) {
                let who = if m.role == "user" { "You" } else { "Local AI" };
                out.push_str(&format!("## {who}\n\n{}\n\n", m.content.trim()));
            }
        }
        match std::fs::write(&dest, out.as_bytes()) {
            Ok(()) => self.status = format!("Saved {} kept message(s) to {}.", self.kept_indices.len(), dest.display()),
            Err(e) => self.status = format!("Save failed: {e}"),
        }
        shred_string(&mut out);
    }

    fn stop_stream(&mut self) {
        stop_tts_slot(&self.tts_slot);
        if self.streaming || self.editing_image {
            self.epoch = self.epoch.wrapping_add(1);
            self.live_epoch.store(self.epoch, Ordering::SeqCst);
            self.streaming = false;
            self.editing_image = false;
            self.status = "Stopped.".to_string();
        }
    }

    fn shred_all(&mut self, erase_server: bool) {
        stop_tts_slot(&self.tts_slot);
        self.epoch = self.epoch.wrapping_add(1);
        self.live_epoch.store(self.epoch, Ordering::SeqCst);
        self.shred_gen = self.shred_gen.wrapping_add(1);
        self.live_shred_gen.store(self.shred_gen, Ordering::SeqCst);
        self.bump_chat_gen();
        self.streaming = false;
        self.editing_image = false;
        self.pending_approval = None;
        self.kept_indices.clear();
        self.expanded_thoughts.clear();
        self.popover = Popover::None;
        self.voice_mode = false;
        self.dictating = false;
        if let Some(flag) = self.rec_stop.take() {
            flag.store(true, Ordering::SeqCst);
        }
        self.compacting = false;
        self.last_activity = Instant::now();

        for m in &mut self.messages {
            m.shred();
        }
        self.messages.clear();
        self.messages.shrink_to_fit();

        shred_string(&mut self.composer);
        for a in &mut self.attachments {
            a.shred();
        }
        self.attachments.clear();
        self.attachments.shrink_to_fit();

        for img in &mut self.pending_images {
            img.shred();
        }
        self.pending_images.clear();
        self.pending_images.shrink_to_fit();
        self.scrub_and_clear_textures();
        self.close_lightbox();

        self.undo.shred_all();

        let cleared = clip::clear_if_ours();
        let clip_note = clip::cleared_sentence(&cleared).unwrap_or_else(|| "Clipboard clean.".to_string());

        if erase_server {
            let ep = self.endpoint.clone();
            let key = self.api_key.clone();
            let tx = self.tx.clone();
            self.status = format!("SHREDDED local RAM and Undo stack. {clip_note} Flushing server slot...");
            std::thread::spawn(move || {
                let res = client::erase_llama_slot(&ep, &key);
                tx.send(WorkerEvent::SlotErased(res));
            });
        } else {
            self.status = format!("SHREDDED local RAM and Undo stack. {clip_note}");
        }
    }

    fn apply_capture_guard(&mut self, frame: &eframe::Frame) {
        #[cfg(windows)]
        {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(handle) = frame.window_handle() {
                if let RawWindowHandle::Win32(h) = handle.as_raw() {
                    if win_capture::set_capture_hidden(h.hwnd.get(), self.capture_hidden) {
                        self.capture_applied = true;
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = frame;
            self.capture_applied = true;
        }
    }

    fn start_dictation(&mut self, auto_send: bool) {
        if self.streaming || self.compacting {
            return;
        }
        // If built-in RAM mic recording is active, clicking mic again stops & transcribes immediately!
        if self.dictating {
            if let Some(flag) = self.rec_stop.take() {
                flag.store(true, Ordering::SeqCst);
                self.status = "Transcribing RAM audio via local Whisper...".to_string();
            }
            return;
        }
        self.last_activity = Instant::now();

        // Priority 1: If user configured a local Whisper server in Settings -> Addons, record straight into RAM (zero popup!)
        if !self.whisper_url.trim().is_empty() {
            self.dictating = true;
            let stop = Arc::new(AtomicBool::new(false));
            self.rec_stop = Some(stop.clone());
            let wurl = self.whisper_url.clone();
            let key = client::key_for_endpoint(&wurl, &self.endpoint, &self.api_key).to_string();
            let shred_gen = self.shred_gen;
            let live_shred = self.live_shred_gen.clone();
            let tx = self.tx.clone();
            self.status = "Recording into RAM (zero popup). Click the mic again when done speaking.".to_string();
            std::thread::spawn(move || {
                let mut result = audio::record_pcm_in_ram(stop, 20)
                    .and_then(|wav| audio::transcribe_whisper_ram(&wurl, &key, wav));
                if live_shred.load(Ordering::SeqCst) == shred_gen {
                    tx.send(WorkerEvent::Dictated { shred_gen, auto_send, result });
                } else if let Ok(ref mut text) = result {
                    shred_string(text);
                }
            });
            return;
        }

        if self.dictation_engine == DictationEngine::Win11Neural {
            self.request_composer_focus = true;
            trigger_win11_voice_typing();
            self.status = if auto_send {
                "Voice mode ON (reads AI replies aloud). Windows 11 Voice Typing (Win+H) opened."
            } else {
                "Windows 11 Voice Typing (Win+H) opened for the composer."
            }
            .to_string();
            return;
        }
        self.dictating = true;
        self.status = if auto_send {
            "Voice mode listening locally (offline SAPI 5)..."
        } else {
            "Listening locally (offline SAPI 5)..."
        }
        .to_string();
        let shred_gen = self.shred_gen;
        let live_shred = self.live_shred_gen.clone();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let mut result = dictate_once_local();
            if live_shred.load(Ordering::SeqCst) == shred_gen {
                tx.send(WorkerEvent::Dictated { shred_gen, auto_send, result });
            } else if let Ok(ref mut text) = result {
                shred_string(text);
            }
        });
    }

    fn drain_events(&mut self) {
        if let Some(err) = clip::take_failure() {
            self.status = err;
        }
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::LiveServersScanned(live) => {
                    self.live_servers = live;
                }
                WorkerEvent::ModelChoicesLoaded(choices) => {
                    self.model_choices = choices;
                }
                WorkerEvent::ModelSwitched { id, result } => {
                    self.switching_model = false;
                    self.switching_started = None;
                    match result {
                        Ok(msg) => {
                            let short = msg.lines().next().unwrap_or("switched").trim();
                            self.status = format!("Model switch ({id}) complete: {short}. Refreshing...");
                            self.refresh_models();
                        }
                        Err(e) => {
                            self.status = format!("Model switch failed: {e}");
                        }
                    }
                }
                WorkerEvent::ModelsLoaded { endpoint, models, server_ctx, error } => {
                    self.endpoint = endpoint;
                    self.models = models;
                    if let Some(n) = server_ctx {
                        self.server_ctx = n;
                    }
                    if !self.models.is_empty() && !self.models.contains(&self.selected_model) {
                        self.selected_model = self.models[0].clone();
                    }
                    if let Some(err) = error {
                        self.connected = false;
                        self.status = err;
                    } else {
                        self.connected = true;
                        let ctx_k = self.effective_ctx_limit() / 1024;
                        self.status = format!("Connected to {} ({}, {}K context). RAM-only burner ready.", self.endpoint, self.selected_model, ctx_k);
                    }
                }
                WorkerEvent::Token { epoch, text } => {
                    if epoch == self.epoch && self.streaming {
                        self.last_activity = Instant::now();
                        if let Some(last) = self.messages.last_mut() {
                            last.content.push_str(&text);
                        }
                    }
                }
                WorkerEvent::Reasoning { epoch, text, elapsed_ms } => {
                    if epoch == self.epoch && self.streaming {
                        self.last_activity = Instant::now();
                        if let Some(last) = self.messages.last_mut() {
                            last.reasoning.push_str(&text);
                            last.thought_ms = elapsed_ms;
                        }
                    }
                }
                WorkerEvent::Finished { epoch, ok, meta, error, tool_calls } => {
                    if epoch == self.epoch {
                        self.streaming = false;
                        self.last_activity = Instant::now();
                        if ok {
                            if let Some(last) = self.messages.last_mut() {
                                last.meta = meta.clone();
                            }
                            if !tool_calls.is_empty() && self.work_dir.is_some() {
                                if let Some(last) = self.messages.last_mut() {
                                    last.tool_calls = tool_calls.clone();
                                }
                                self.process_tool_calls(tool_calls);
                            } else {
                                self.status = format!("Done ({meta}). Press SHRED when finished.");
                                if self.voice_mode {
                                    if let Some(reply) = self.messages.last().map(|m| m.content.clone()) {
                                        if !reply.trim().is_empty() {
                                            speak_local_async(reply, self.tts_slot.clone());
                                        }
                                    }
                                }
                                if self.auto_compact && self.messages.len() >= 4 {
                                    let used = client::estimate_history_tokens(&self.system_prompt, &self.messages);
                                    let limit = self.effective_ctx_limit();
                                    if used * 100 >= limit * 80 {
                                        self.start_compaction();
                                    }
                                }
                            }
                        } else if let Some(err) = error {
                            if let Some(last) = self.messages.last_mut() {
                                last.meta = "failed".to_string();
                            }
                            self.status = err;
                        }
                    }
                }
                WorkerEvent::SlotErased(res) => match res {
                    Ok(note) => self.status = format!("SHREDDED local RAM and clipboard. Server: {note}."),
                    Err(err) => self.status = format!("SHREDDED local RAM and clipboard. Server note: {err}."),
                },
                WorkerEvent::Dictated { shred_gen, auto_send, mut result } => {
                    if !dictation_event_is_current(shred_gen, self.shred_gen) {
                        if let Ok(ref mut text) = result {
                            shred_string(text);
                        }
                        continue;
                    }
                    self.dictating = false;
                    self.rec_stop = None;
                    self.last_activity = Instant::now();
                    match result {
                        Ok(text) => {
                            if !self.composer.is_empty() && !self.composer.ends_with(' ') {
                                self.composer.push(' ');
                            }
                            self.composer.push_str(&text);
                            if auto_send {
                                self.send_message();
                            } else {
                                self.status = "Dictation added to composer (audio buffer zeroed).".to_string();
                            }
                        }
                        Err(e) => {
                            self.status = e;
                        }
                    }
                }
                WorkerEvent::Compacted { epoch, shred_gen, chat_gen, mut result } => {
                    if !compaction_event_is_current(epoch, self.epoch, shred_gen, self.shred_gen, chat_gen, self.chat_gen) {
                        if let Ok(ref mut summary) = result {
                            shred_string(summary);
                        }
                        continue;
                    }
                    self.compacting = false;
                    match result {
                        Ok(summary) => {
                            let old_count = self.messages.len();
                            for m in &mut self.messages {
                                m.shred();
                            }
                            self.messages.clear();
                            self.kept_indices.clear();
                            self.expanded_thoughts.clear();
                            self.scrub_and_clear_textures();
                            self.close_lightbox();
                            // Keep strict [user, assistant] alternation for Qwen/Gemma/Llama Jinja templates!
                            let mut anchor = ChatMessage::text("user", "Summarize our earlier conversation context.".to_string());
                            anchor.meta = "__compact_anchor__".to_string();
                            self.messages.push(anchor);
                            let mut brief = ChatMessage::text("assistant", format!("[Compacted memory from {old_count} earlier messages]\n\n{summary}"));
                            brief.meta = "compacted in RAM + server slot flushed".to_string();
                            self.messages.push(brief);
                            let ep = self.endpoint.clone();
                            let key = self.api_key.clone();
                            std::thread::spawn(move || {
                                let _ = client::erase_llama_slot(&ep, &key);
                            });
                            self.status = format!("Compacted {old_count} messages in RAM, zeroed old buffers, and flushed server KV slot.");
                        }
                        Err(e) => {
                            self.status = e;
                        }
                    }
                }
                WorkerEvent::ImageGenerated { epoch, shred_gen, mut prompt, mut result } => {
                    if !image_edit_event_is_current(epoch, self.epoch, shred_gen, self.shred_gen) {
                        shred_string(&mut prompt);
                        if let Ok((ref mut b64, _)) = result {
                            shred_string(b64);
                        }
                        continue;
                    }
                    self.streaming = false;
                    self.last_activity = Instant::now();
                    match result {
                        Ok((b64, bytes)) => {
                            let id = self.next_img_id;
                            self.next_img_id += 1;
                            let mut reply = ChatMessage::text("assistant", format!("Generated in RAM for: {prompt}"));
                            reply.meta = format!("ephemeral image ({} KB) - zeroed on SHRED", (bytes + 1023) / 1024);
                            reply.images.push(ImageAttachment {
                                id,
                                name: format!("generated-{id}.png"),
                                mime: "image/png".to_string(),
                                b64,
                                bytes,
                            });
                            self.messages.push(reply);
                            self.status = "Generated ephemeral image strictly in RAM. Click to enlarge, zoom, or edit; SHRED to wipe.".to_string();
                        }
                        Err(e) => {
                            self.status = e;
                        }
                    }
                    shred_string(&mut prompt);
                }
                WorkerEvent::ImageEdited {
                    epoch,
                    shred_gen,
                    mut source_name,
                    mut edit_prompt,
                    mut strategy,
                    mut result,
                } => {
                    if !image_edit_event_is_current(epoch, self.epoch, shred_gen, self.shred_gen) {
                        drop_stale_image_edit(&mut source_name, &mut edit_prompt, &mut strategy, &mut result);
                        continue;
                    }
                    self.editing_image = false;
                    self.last_activity = Instant::now();
                    match result {
                        Ok((mime, b64, bytes)) => {
                            let id = self.next_img_id;
                            self.next_img_id += 1;
                            let ext = match mime.as_str() {
                                "image/jpeg" => "jpg",
                                "image/gif" => "gif",
                                "image/bmp" => "bmp",
                                _ => "png",
                            };
                            let mut reply = ChatMessage::text(
                                "assistant",
                                format!("Edited `{source_name}` in RAM: {edit_prompt}"),
                            );
                            reply.meta = format!(
                                "edited in RAM via {strategy} ({} KB) · zeroed on SHRED",
                                (bytes + 1023) / 1024
                            );
                            reply.images.push(ImageAttachment {
                                id,
                                name: format!("edited-{id}.{ext}"),
                                mime,
                                b64,
                                bytes,
                            });
                            self.bump_chat_gen();
                            self.messages.push(reply);
                            if let Some(lb) = &mut self.lightbox {
                                lb.image_id = id;
                                lb.reset_fit();
                                shred_string(&mut lb.edit_prompt);
                            }
                            self.status = format!(
                                "Edited image added to chat strictly in RAM ({} KB). Click to zoom or edit again; SHRED wipes all.",
                                (bytes + 1023) / 1024
                            );
                        }
                        Err(e) => {
                            self.status = e;
                        }
                    }
                    shred_string(&mut source_name);
                    shred_string(&mut edit_prompt);
                    shred_string(&mut strategy);
                }
                WorkerEvent::EndpointTested { kind, ok, detail } => {
                    if kind == "whisper" {
                        self.whisper_test_note = Some((ok, detail));
                    } else {
                        self.image_test_note = Some((ok, detail));
                    }
                }
                WorkerEvent::ShredDrillDone(rep) => {
                    self.shred_drill_running = false;
                    self.status = if rep.ok {
                        format!(
                            "RAM wipe verified: {} heap copies wiped to 0 across {:.1} MB in {} ms.",
                            rep.copies_before, rep.scanned_mb, rep.elapsed_ms
                        )
                    } else {
                        format!("RAM wipe check saw {} remaining copies.", rep.copies_after)
                    };
                    self.shred_drill_report = Some(rep);
                }
                WorkerEvent::ScreenSightCaptured { shred_gen, mut result } => {
                    if shred_gen != self.shred_gen {
                        if let Ok(ref mut att) = result {
                            att.shred();
                        }
                    } else {
                        match result {
                            Ok(att) => {
                                let kb = (att.bytes + 1023) / 1024;
                                self.pending_images.push(att);
                                self.status = format!(
                                    "Live screen frame captured strictly in RAM ({kb} KB, 0 disk files, Burner window excluded). Ask away!"
                                );
                            }
                            Err(e) => self.status = e,
                        }
                    }
                }
            }
        }
    }
}

impl eframe::App for BurnerApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shred_all(false);
        let _ = client::erase_llama_slot(&self.endpoint, &self.api_key);
        shred_string(&mut self.api_key);
        shred_string(&mut self.system_prompt);
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if !self.capture_applied {
            self.apply_capture_guard(frame);
        }
        self.drain_events();

        if self.idle_shred_mins > 0
            && !self.streaming
            && !self.editing_image
            && (!self.messages.is_empty()
                || !self.composer.is_empty()
                || !self.attachments.is_empty()
                || !self.pending_images.is_empty()
                || self.lightbox.is_some())
        {
            let limit = Duration::from_secs(self.idle_shred_mins * 60);
            if self.last_activity.elapsed() >= limit {
                self.shred_all(true);
                self.status = format!("Auto-shredded after {} min idle.", self.idle_shred_mins);
            } else {
                ctx.request_repaint_after(Duration::from_secs(5));
            }
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect()
        });
        for path in dropped {
            self.attach_path(&path);
        }

        if ctx.input(|i| i.modifiers.ctrl && i.modifiers.shift && i.key_pressed(egui::Key::Delete)) {
            self.shred_all(true);
        }
        if ctx.input(|i| i.modifiers.command && i.modifiers.shift && i.key_pressed(egui::Key::S)) {
            let id = self.next_img_id;
            self.next_img_id += 1;
            let shred_gen = self.shred_gen;
            let tx = self.tx.clone();
            self.status = "Capturing live screen frame strictly in RAM (0 disk writes)...".to_string();
            std::thread::spawn(move || {
                let result = capture_screen_in_ram_burner(id);
                tx.send(WorkerEvent::ScreenSightCaptured { shred_gen, result });
            });
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::M)) {
            self.start_dictation(false);
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            stop_tts_slot(&self.tts_slot);
            if self.lightbox.is_some() {
                self.close_lightbox();
            } else if self.popover != Popover::None {
                self.popover = Popover::None;
            } else if self.settings_open {
                self.settings_open = false;
            } else if self.streaming || self.editing_image {
                self.stop_stream();
            } else if self.voice_mode {
                self.voice_mode = false;
                self.status = "Voice mode off.".to_string();
            }
        }
        // Track recent Ctrl/Cmd press so fast Ctrl+V taps still catch V release even if Ctrl lifts first.
        // In egui-winit 0.31, Ctrl+V consumes the Key::V press event; only the Key::V release survives
        // when the clipboard holds a screenshot instead of text.
        if ctx.input(|i| i.modifiers.command) {
            self.ctrl_seen_at = Some(Instant::now());
        }
        let ctrl_recent = self.ctrl_seen_at.map(|t| t.elapsed() < Duration::from_millis(250)).unwrap_or(false);
        let paste_pressed = ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(e, egui::Event::Paste(s) if s.is_empty())
                    || matches!(e, egui::Event::Key { key: egui::Key::V, pressed: false, modifiers, .. } if modifiers.command || ctrl_recent)
            })
        });
        if paste_pressed {
            let _ = self.paste_image_if_present(true);
        }
        self.ensure_preview_textures(ctx);

        let p = palette_for(self.theme);
        let accent = self.accent();
        let mut theme_dirty = false;

        // Clean minimal top bar (model & permissions live inside the floating composer pill)
        egui::TopBottomPanel::top("top_bar")
            .frame(egui::Frame::NONE.fill(p.bg).inner_margin(Margin::symmetric(18, 9)).stroke(Stroke::new(1.0_f32, p.line)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PASSAGE BURNER").strong().size(14.5).color(accent));
                    ui.label(RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).small().color(p.text_dim));
                    ui.add_space(10.0);

                    if let Some(d) = &self.work_dir {
                        let leaf = d.file_name().and_then(|n| n.to_str()).unwrap_or("folder");
                        let folder_btn = egui::Button::new(RichText::new(format!("Folder: {leaf}")).small().color(GOOD))
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, GOOD))
                            .corner_radius(CornerRadius::same(10));
                        if ui.add(folder_btn).on_hover_text("Jailed work folder active. Click to unmount.").clicked() {
                            self.work_dir = None;
                            self.pending_approval = None;
                            self.status = "Work folder unmounted.".to_string();
                        }
                        if self.undo.len() > 0 {
                            let undo_btn = egui::Button::new(RichText::new(format!("Undo ({})", self.undo.len())).small())
                                .fill(p.card)
                                .stroke(Stroke::new(1.0_f32, p.line))
                                .corner_radius(CornerRadius::same(10));
                            if ui.add(undo_btn).on_hover_text("Revert the last tool file edit from RAM").clicked() {
                                match self.undo.undo_last() {
                                    Ok(msg) | Err(msg) => self.status = msg,
                                }
                            }
                        }
                    }

                    if !self.kept_indices.is_empty() {
                        let save_btn = egui::Button::new(RichText::new(format!("Save selected ({})", self.kept_indices.len())).small().color(GOOD))
                            .fill(p.card_raised)
                            .stroke(Stroke::new(1.0_f32, GOOD))
                            .corner_radius(CornerRadius::same(10));
                        if ui.add(save_btn).on_hover_text("Export only the ticked Keep messages to Markdown").clicked() {
                            self.save_selected_markdown();
                        }
                    }

                    // Live Context Window meter + manual Compact button
                    let ctx_used = client::estimate_history_tokens(&self.system_prompt, &self.messages);
                    let ctx_limit = self.effective_ctx_limit();
                    let ctx_pct = ((ctx_used * 100) / ctx_limit).min(100);
                    let ctx_col = if ctx_pct >= 85 {
                        Color32::from_rgb(235, 92, 118)
                    } else if ctx_pct >= 65 {
                        Color32::from_rgb(245, 178, 72)
                    } else {
                        p.text_dim
                    };
                    let used_str = if ctx_used >= 1000 {
                        format!("{:.1}K", ctx_used as f32 / 1000.0)
                    } else {
                        format!("{ctx_used}")
                    };
                    let lim_str = format!("{}K", ctx_limit / 1024);
                    ui.label(RichText::new(format!("Context {used_str} / {lim_str} ({ctx_pct}%)")).small().color(ctx_col))
                        .on_hover_text("Estimated tokens in RAM vs active server context window (auto-compacts at 80% when enabled)");

                    if self.messages.len() >= 2 && !self.streaming {
                        let cmp_label = if self.compacting { "Compacting..." } else { "Compact" };
                        let cmp_btn = egui::Button::new(RichText::new(cmp_label).small().color(if self.compacting { accent } else { p.text }))
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, p.line))
                            .corner_radius(CornerRadius::same(8));
                        if ui
                            .add_enabled(!self.compacting, cmp_btn)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Summarize older messages in RAM and zero the old buffers to free context space")
                            .clicked()
                        {
                            self.start_compaction();
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let shred_btn = egui::Button::new(RichText::new("SHRED").strong().color(Color32::WHITE))
                            .fill(DANGER_FILL)
                            .corner_radius(CornerRadius::same(8));
                        if ui
                            .add(shred_btn)
                            .on_hover_text("Zero all RAM buffers, Undo stack, private clipboard, and flush server slot (Ctrl+Shift+Delete)")
                            .clicked()
                        {
                            self.shred_all(true);
                        }

                        ui.add_space(6.0);
                        let set_btn = egui::Button::new(RichText::new("Settings").color(if self.settings_open { accent } else { p.text }))
                            .fill(if self.settings_open { p.card_raised } else { p.card })
                            .stroke(Stroke::new(1.0_f32, if self.settings_open { accent } else { p.line }))
                            .corner_radius(CornerRadius::same(8));
                        if ui.add(set_btn).on_hover_text("Open floating Settings modal (General, Appearance, Models, Privacy, Shortcuts)").clicked() {
                            self.popover = Popover::None;
                            self.settings_open = !self.settings_open;
                        }

                        ui.add_space(6.0);
                        let cap_label = if self.capture_hidden { "Capture: Hidden" } else { "Capture: Visible" };
                        let cap_btn = egui::Button::new(
                            RichText::new(cap_label).small().color(if self.capture_hidden { GOOD } else { p.text_dim }),
                        )
                        .fill(p.card)
                        .stroke(Stroke::new(1.0_f32, p.line))
                        .corner_radius(CornerRadius::same(8));
                        if ui
                            .add(cap_btn)
                            .on_hover_text("Hide this window from screen capture / OBS / Recall (switch to Visible to take screenshots)")
                            .clicked()
                        {
                            self.capture_hidden = !self.capture_hidden;
                            self.capture_applied = false;
                        }
                    });
                });
            });

        // Slim bottom status strip
        egui::TopBottomPanel::bottom("status_strip")
            .frame(egui::Frame::NONE.fill(p.bg).inner_margin(Margin::symmetric(18, 5)).stroke(Stroke::new(1.0_f32, p.line)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.status).small().color(p.text_dim));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let send_hint = if self.ctrl_enter_send { "Ctrl+Enter send" } else { "Enter send" };
                        ui.label(RichText::new(format!("{send_hint}  |  Ctrl+V paste screenshot  |  Esc stop  |  Ctrl+Shift+Del shred")).small().color(Color32::from_rgb(122, 132, 148)));
                    });
                });
            });

        // Centered unified floating composer pill
        egui::TopBottomPanel::bottom("composer_dock")
            .frame(egui::Frame::NONE.fill(p.bg).inner_margin(Margin::symmetric(18, 12)))
            .show(ctx, |ui| {
                let col_w = self.col_width(ui.available_width());
                let pad = ((ui.available_width() - col_w) * 0.5).max(0.0);
                let mut approval_choice: Option<bool> = None;

                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    ui.vertical(|ui| {
                        ui.set_width(col_w);

                        // Inline write approval card for jailed Tools in Ask mode
                        if let Some(pending) = &self.pending_approval {
                            egui::Frame::NONE
                                .fill(p.card_raised)
                                .stroke(Stroke::new(1.0_f32, accent))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(14, 9))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("Approve file write? {}", pending.summary)).strong().color(p.text));
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.add(egui::Button::new("Decline").fill(p.btn).corner_radius(CornerRadius::same(8))).clicked() {
                                                approval_choice = Some(false);
                                            }
                                            if ui.add(egui::Button::new(RichText::new("Allow").strong().color(Color32::BLACK)).fill(GOOD).corner_radius(CornerRadius::same(8))).clicked() {
                                                approval_choice = Some(true);
                                            }
                                        });
                                    });
                                });
                            ui.add_space(8.0);
                        }

                        // Unified rounded composer container
                        let border_col = if self.composer_focused { accent.linear_multiply(0.75) } else { p.line };
                        egui::Frame::NONE
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, border_col))
                            .corner_radius(CornerRadius::same(14))
                            .inner_margin(Margin::symmetric(14, 10))
                            .show(ui, |ui| {
                                if !self.attachments.is_empty() || !self.pending_images.is_empty() {
                                    ui.horizontal_wrapped(|ui| {
                                        let mut rem_txt: Option<usize> = None;
                                        for (i, att) in self.attachments.iter().enumerate() {
                                            if ui
                                                .add(
                                                    egui::Button::new(RichText::new(format!("x {} ({} B)", att.name, att.bytes)).small())
                                                        .fill(p.card_raised)
                                                        .corner_radius(CornerRadius::same(8)),
                                                )
                                                .on_hover_text("Click to remove attached file from RAM")
                                                .clicked()
                                            {
                                                rem_txt = Some(i);
                                            }
                                        }
                                        if let Some(i) = rem_txt {
                                            let mut a = self.attachments.remove(i);
                                            a.shred();
                                        }
                                        let mut rem_img: Option<usize> = None;
                                        let mut open_pending_lb: Option<(u64, bool)> = None;
                                        for (i, img) in self.pending_images.iter().enumerate() {
                                            egui::Frame::NONE
                                                .fill(p.card_raised)
                                                .stroke(Stroke::new(1.0_f32, p.line))
                                                .corner_radius(CornerRadius::same(8))
                                                .inner_margin(Margin::symmetric(6, 4))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        if let Some(tex) = self.textures.get(&img.id) {
                                                            let sz = tex.size_vec2();
                                                            let aspect = (sz.x / sz.y.max(1.0)).clamp(0.5, 2.0);
                                                            let thumb = egui::vec2(38.0 * aspect, 38.0);
                                                            if ui
                                                                .add(egui::Image::new((tex.id(), thumb)).corner_radius(CornerRadius::same(5)).sense(egui::Sense::click()))
                                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                                .on_hover_text("Click to enlarge, pinch/scroll to zoom, or edit")
                                                                .clicked()
                                                            {
                                                                open_pending_lb = Some((img.id, false));
                                                            }
                                                        }
                                                        ui.vertical(|ui| {
                                                            ui.label(RichText::new(&img.name).small().color(GOOD));
                                                            ui.label(RichText::new(format!("{} KB", (img.bytes + 1023) / 1024)).small().color(p.text_dim));
                                                        });
                                                        if ui
                                                            .add(egui::Button::new(RichText::new("x").small()).fill(Color32::TRANSPARENT))
                                                            .on_hover_text("Remove image")
                                                            .clicked()
                                                        {
                                                            rem_img = Some(i);
                                                        }
                                                    });
                                                });
                                        }
                                        if let Some((img_id, edit_open)) = open_pending_lb {
                                            self.open_lightbox(img_id, edit_open);
                                        }
                                        if let Some(i) = rem_img {
                                            let mut img = self.pending_images.remove(i);
                                            if let Some(mut tex) = self.textures.remove(&img.id) {
                                                scrub_texture(&mut tex);
                                            }
                                            self.failed_textures.remove(&img.id);
                                            if self.lightbox.as_ref().map(|lb| lb.image_id) == Some(img.id) {
                                                self.close_lightbox();
                                            }
                                            img.shred();
                                        }
                                    });
                                    ui.add_space(6.0);
                                }

                                let hint = if self.ctrl_enter_send {
                                    "Ask anything, Ctrl+V a screenshot, or drop files here. Ctrl+Enter sends."
                                } else {
                                    "Ask anything, Ctrl+V a screenshot, or drop files here. Enter sends, Shift+Enter for new line."
                                };
                                let resp = ui.add_sized(
                                    [ui.available_width(), 46.0],
                                    egui::TextEdit::multiline(&mut self.composer).frame(false).hint_text(hint),
                                );
                                if self.request_composer_focus {
                                    resp.request_focus();
                                    self.request_composer_focus = false;
                                }
                                self.composer_focused = resp.has_focus();
                                if resp.changed() {
                                    self.last_activity = Instant::now();
                                }
                                let trigger_send = self.lightbox.is_none()
                                    && resp.has_focus()
                                    && ctx.input(|i| {
                                        if self.ctrl_enter_send {
                                            i.key_pressed(egui::Key::Enter) && i.modifiers.command
                                        } else {
                                            i.key_pressed(egui::Key::Enter) && !i.modifiers.shift
                                        }
                                    });
                                if trigger_send {
                                    self.composer = self.composer.trim_end_matches(&['\n', '\r'][..]).to_string();
                                    self.send_message();
                                }

                                ui.add_space(6.0);

                                // Bottom action row INSIDE the unified composer card
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;

                                    // 1. "+" Add Context button (opens floating Context popover)
                                    let (plus_rect, plus_resp) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
                                    let plus_active = self.popover == Popover::Context;
                                    if plus_active || plus_resp.hovered() {
                                        ui.painter().rect_filled(plus_rect, CornerRadius::same(14), p.card_raised);
                                    }
                                    paint_plus(ui.painter(), plus_rect.center(), if plus_active || plus_resp.hovered() { p.text } else { p.text_dim });
                                    if plus_resp
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text("Add context: attach files (RAM-only) or mount a jailed work folder")
                                        .clicked()
                                    {
                                        if self.popover == Popover::Context {
                                            self.popover = Popover::None;
                                        } else {
                                            self.popover = Popover::Context;
                                            self.popover_anchor = egui::pos2(plus_rect.left(), plus_rect.top() - 8.0);
                                        }
                                    }

                                    // 2. Model + Thinking pill (opens floating Model popover)
                                    let model_name = if self.selected_model.is_empty() {
                                        if self.connected { "connected" } else { "offline" }
                                    } else {
                                        self.selected_model.as_str()
                                    };
                                    let model_active = self.popover == Popover::Model;
                                    let model_id = ui.id().with("composer_model_pill");
                                    let was_hovered = ctx.memory(|m| m.data.get_temp::<bool>(model_id).unwrap_or(false));
                                    let pill_bg = if model_active || was_hovered { p.card_raised } else { Color32::TRANSPARENT };
                                    let model_resp = egui::Frame::NONE
                                        .fill(pill_bg)
                                        .corner_radius(CornerRadius::same(8))
                                        .inner_margin(Margin::symmetric(8, 4))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                let (dot_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                                                ui.painter().circle_filled(dot_r.center(), 3.6, if self.connected { GOOD } else { Color32::from_rgb(200, 95, 95) });
                                                ui.label(RichText::new(model_name).color(if self.connected { p.text } else { p.text_dim }));
                                                if self.thinking {
                                                    ui.label(RichText::new("Thinking").small().color(accent));
                                                }
                                                let (ch_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                                                paint_chevron(ui.painter(), ch_r.center(), model_active, p.text_dim);
                                            });
                                        })
                                        .response
                                        .interact(egui::Sense::click());
                                    let model_rect = model_resp.rect;
                                    ctx.memory_mut(|m| m.data.insert_temp(model_id, model_resp.hovered()));
                                    if model_resp
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text("Switch local model, toggle Deep thinking (step-by-step reasoning), or configure server")
                                        .clicked()
                                    {
                                        if self.popover == Popover::Model {
                                            self.popover = Popover::None;
                                        } else {
                                            self.popover = Popover::Model;
                                            self.popover_anchor = egui::pos2(model_rect.left(), model_rect.top() - 8.0);
                                        }
                                    }

                                    // Right side: Permission pill (when folder open) + Mic (Ctrl+M) + Send/Voice/Stop circle
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;

                                        // Circular Action Button: Stop (streaming) | Send (has text/files/images) | Start Voice Mode (empty)
                                        let can_send = !self.composer.trim().is_empty() || !self.attachments.is_empty() || !self.pending_images.is_empty();
                                        let (send_rect, send_resp) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
                                        if self.streaming {
                                            let bg = if send_resp.hovered() { Color32::from_rgb(175, 32, 64) } else { DANGER_FILL };
                                            ui.painter().circle_filled(send_rect.center(), 14.0, bg);
                                            let sq = egui::Rect::from_center_size(send_rect.center(), egui::vec2(8.5, 8.5));
                                            ui.painter().rect_filled(sq, CornerRadius::same(2), Color32::WHITE);
                                            if send_resp
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text("Stop generating (Esc)")
                                                .clicked()
                                            {
                                                self.stop_stream();
                                            }
                                        } else if can_send {
                                            let bg = if send_resp.hovered() { accent.linear_multiply(1.12) } else { accent };
                                            ui.painter().circle_filled(send_rect.center(), 14.0, bg);
                                            paint_arrow_up(ui.painter(), send_rect.center(), Color32::WHITE);
                                            if send_resp
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text(if self.ctrl_enter_send { "Send message (Ctrl+Enter)" } else { "Send message (Enter)" })
                                                .clicked()
                                            {
                                                self.send_message();
                                            }
                                        } else {
                                            let bg = if self.voice_mode || self.dictating {
                                                accent
                                            } else if send_resp.hovered() {
                                                Color32::from_rgb(245, 247, 250)
                                            } else {
                                                Color32::from_rgb(228, 232, 238)
                                            };
                                            let fg = if self.voice_mode || self.dictating { Color32::WHITE } else { Color32::from_rgb(18, 18, 22) };
                                            ui.painter().circle_filled(send_rect.center(), 14.0, bg);
                                            paint_waveform(ui.painter(), send_rect.center(), fg);
                                            let tip = if self.voice_mode {
                                                "Voice mode ON (speaks AI replies aloud). Click to turn Voice mode OFF."
                                            } else if !self.whisper_url.trim().is_empty() {
                                                "Start Voice mode (RAM-only local Whisper mic + local offline read-aloud)"
                                            } else if self.dictation_engine == DictationEngine::Win11Neural {
                                                "Start Voice mode (opens Win+H Voice Typing + reads AI replies aloud locally)"
                                            } else {
                                                "Start Voice mode (100% offline local mic + reads AI replies aloud locally)"
                                            };
                                            let resp = send_resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip);
                                            if resp.clicked() || resp.secondary_clicked() {
                                                if self.voice_mode {
                                                    self.voice_mode = false;
                                                    stop_tts_slot(&self.tts_slot);
                                                    self.status = "Voice mode off.".to_string();
                                                } else {
                                                    self.voice_mode = true;
                                                    self.start_dictation(true);
                                                }
                                            }
                                        }

                                        // Record Audio mic button (Ctrl+M) - honest tooltip matching active engine
                                        let (mic_rect, mic_resp) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
                                        if self.dictating || mic_resp.hovered() {
                                            let bg = if self.dictating { DANGER_FILL } else { p.card_raised };
                                            ui.painter().circle_filled(mic_rect.center(), 13.5, bg);
                                        }
                                        let mic_fg = if self.dictating { Color32::WHITE } else if mic_resp.hovered() { p.text } else { p.text_dim };
                                        paint_mic(ui.painter(), mic_rect.center(), mic_fg);
                                        let mic_tip = if !self.whisper_url.trim().is_empty() {
                                            "Record Audio (Ctrl+M) - built-in RAM mic via local Whisper (zero popup, zero cloud)"
                                        } else if self.dictation_engine == DictationEngine::Win11Neural {
                                            "Dictate (Ctrl+M) - opens Windows 11 Voice Typing (Win+H)"
                                        } else {
                                            "Record Audio (Ctrl+M) - air-gapped offline Windows SAPI 5 dictation"
                                        };
                                        if mic_resp
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text(mic_tip)
                                            .clicked()
                                        {
                                            self.start_dictation(false);
                                        }

                                        // Permission Mode pill (only shown when a folder is open for AI)
                                        if self.work_dir.is_some() {
                                            let perm_short = match self.perm_mode {
                                                PermMode::Ask => "Ask",
                                                PermMode::Auto => "Auto",
                                                PermMode::Plan => "Plan",
                                            };
                                            let perm_active = self.popover == Popover::Perm;
                                            let perm_id = ui.id().with("composer_perm_pill");
                                            let perm_hov = ctx.memory(|m| m.data.get_temp::<bool>(perm_id).unwrap_or(false));
                                            let perm_bg = if perm_active || perm_hov { p.card_raised } else { Color32::TRANSPARENT };
                                            let perm_resp = egui::Frame::NONE
                                                .fill(perm_bg)
                                                .corner_radius(CornerRadius::same(8))
                                                .inner_margin(Margin::symmetric(8, 4))
                                                .show(ui, |ui| {
                                                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                                        ui.spacing_mut().item_spacing.x = 5.0;
                                                        let (sh_r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                                                        paint_shield(ui.painter(), sh_r.center(), p.text, self.perm_mode == PermMode::Auto);
                                                        ui.label(RichText::new(perm_short).small().color(p.text));
                                                        let (ch_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                                                        paint_chevron(ui.painter(), ch_r.center(), perm_active, p.text_dim);
                                                    });
                                                })
                                                .response
                                                .interact(egui::Sense::click());
                                            let perm_rect = perm_resp.rect;
                                            ctx.memory_mut(|m| m.data.insert_temp(perm_id, perm_resp.hovered()));
                                            if perm_resp
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text("Control whether the AI asks before editing files in your open folder")
                                                .clicked()
                                            {
                                                if self.popover == Popover::Perm {
                                                    self.popover = Popover::None;
                                                } else {
                                                    self.popover = Popover::Perm;
                                                    self.popover_anchor = egui::pos2(perm_rect.right(), perm_rect.top() - 8.0);
                                                }
                                            }
                                        }
                                    });
                                });
                            });
                    });
                });

                if let Some(choice) = approval_choice {
                    self.resolve_approval(choice);
                }
            });

        // Centered reading column
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(p.bg).inner_margin(Margin::symmetric(16, 12)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                    let col_w = self.col_width(ui.available_width());
                    let pad = ((ui.available_width() - col_w) * 0.5).max(0.0);
                    let mut regen_clicked = false;
                    let mut edit_user_idx: Option<usize> = None;
                    let mut open_chat_lb: Option<(u64, bool)> = None;
                    let total_msgs = self.messages.len();
                    ui.horizontal(|ui| {
                        ui.add_space(pad);
                        ui.vertical(|ui| {
                            ui.set_width(col_w);
                            if self.switching_model {
                                let secs = self.switching_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                                egui::Frame::NONE
                                    .fill(p.card_raised)
                                    .stroke(Stroke::new(1.0_f32, accent))
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::symmetric(14, 10))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!("Loading {} on server ({secs}s)... chat resumes automatically as soon as it answers.", self.switching_label))
                                                .strong()
                                                .color(p.text),
                                        );
                                    });
                                ui.add_space(8.0);
                            }
                            if self.messages.is_empty() {
                                ui.add_space(64.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(RichText::new("Burner chat").heading().strong().color(p.text));
                                    ui.add_space(8.0);
                                    ui.label(RichText::new("Everything stays in zero-on-free RAM. Nothing is written to disk.").color(p.text_dim));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("Paste screenshots (Ctrl+V), drop CSV/JSON/text/PNG files, or open a folder via +.").small().color(p.text_dim));
                                    if !self.connected {
                                        ui.add_space(20.0);
                                        egui::Frame::NONE
                                            .fill(p.card)
                                            .stroke(Stroke::new(1.0_f32, p.line))
                                            .corner_radius(CornerRadius::same(12))
                                            .inner_margin(Margin::symmetric(20, 16))
                                            .show(ui, |ui| {
                                                ui.set_max_width(480.0);
                                                ui.vertical_centered(|ui| {
                                                    ui.label(RichText::new("No local AI server detected yet").strong().color(p.text));
                                                    ui.add_space(6.0);
                                                    ui.label(
                                                        RichText::new("Start Ollama (:11434), LM Studio (:1234), or llama-server (:8080) on this PC and click Retry, or open Server Settings to enter a LAN URL.")
                                                            .small()
                                                            .color(p.text_dim),
                                                    );
                                                    ui.add_space(12.0);
                                                    ui.horizontal(|ui| {
                                                        if ui
                                                            .add(egui::Button::new(RichText::new("Retry auto-detect").strong()).fill(p.btn).corner_radius(CornerRadius::same(8)))
                                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                            .clicked()
                                                        {
                                                            self.auto_detect_now();
                                                        }
                                                        if ui
                                                            .add(egui::Button::new("Server settings").fill(p.card_raised).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(8)))
                                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                            .clicked()
                                                        {
                                                            self.settings_tab = SettingsTab::Models;
                                                            self.settings_open = true;
                                                        }
                                                    });
                                                });
                                            });
                                    }
                                });
                            }
                            for (idx, msg) in self.messages.iter().enumerate() {
                                if msg.meta == "__compact_anchor__" {
                                    continue;
                                }
                                if msg.role == "tool" {
                                    let preview: String = msg.content.lines().next().unwrap_or("").chars().take(90).collect();
                                    ui.label(RichText::new(format!("[tool result] {preview}")).small().color(p.text_dim));
                                    ui.add_space(4.0);
                                    continue;
                                }
                                let is_user = msg.role == "user";
                                let is_last_assistant = !is_user && idx + 1 == total_msgs;
                                let fill = if is_user { p.card_raised } else { p.card };
                                egui::Frame::NONE
                                    .fill(fill)
                                    .stroke(Stroke::new(1.0_f32, p.line))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(14, 10))
                                    .show(ui, |ui| {
                                        ui.set_width(col_w - 28.0);
                                        ui.horizontal(|ui| {
                                            let who = if is_user { "You" } else { "Local AI" };
                                            ui.label(RichText::new(who).strong().small().color(if is_user { p.text_dim } else { accent }));
                                            let mut kept = self.kept_indices.contains(&idx);
                                            if ui.checkbox(&mut kept, RichText::new("Keep").small().color(p.text_dim)).changed() {
                                                if kept {
                                                    self.kept_indices.insert(idx);
                                                } else {
                                                    self.kept_indices.remove(&idx);
                                                }
                                            }
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if !msg.content.is_empty()
                                                    && ui
                                                        .add(egui::Button::new(RichText::new("Private Copy").small().color(p.text_dim)).fill(Color32::TRANSPARENT))
                                                        .on_hover_text("Copies without Windows Clipboard History or Cloud sync")
                                                        .clicked()
                                                {
                                                    match clip::copy_private(&msg.content) {
                                                        Ok(()) => self.status = format!("Message {} copied privately (excluded from Win+V and Cloud Clipboard).", idx + 1),
                                                        Err(e) => self.status = format!("Copy failed: {e}"),
                                                    }
                                                }
                                                if is_user
                                                    && !self.streaming
                                                    && !msg.content.is_empty()
                                                    && ui
                                                        .add(egui::Button::new(RichText::new("Edit").small().color(p.text_dim)).fill(Color32::TRANSPARENT))
                                                        .on_hover_text("Load this message back into the composer and trim replies below it")
                                                        .clicked()
                                                {
                                                    edit_user_idx = Some(idx);
                                                }
                                                if is_last_assistant && !self.streaming {
                                                    let retry_lbl = if msg.meta == "failed" { "Retry" } else { "Regenerate" };
                                                    let retry_col = if msg.meta == "failed" { accent } else { p.text_dim };
                                                    if ui
                                                        .add(egui::Button::new(RichText::new(retry_lbl).small().color(retry_col)).fill(Color32::TRANSPARENT))
                                                        .clicked()
                                                    {
                                                        regen_clicked = true;
                                                    }
                                                }
                                            });
                                        });
                                        if !msg.images.is_empty() {
                                            ui.add_space(4.0);
                                            ui.horizontal_wrapped(|ui| {
                                                for img in &msg.images {
                                                    if let Some(tex) = self.textures.get(&img.id) {
                                                        let [px_w, px_h] = tex.size();
                                                        let sz = tex.size_vec2();
                                                        let max_h = 150.0_f32;
                                                        let max_w = 260.0_f32;
                                                        let scale = (max_h / sz.y.max(1.0)).min(max_w / sz.x.max(1.0)).min(1.0);
                                                        let draw_sz = sz * scale;
                                                        egui::Frame::NONE
                                                            .fill(p.panel)
                                                            .stroke(Stroke::new(1.0_f32, p.line))
                                                            .corner_radius(CornerRadius::same(8))
                                                            .inner_margin(Margin::same(5))
                                                            .show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    if ui
                                                                        .add(
                                                                            egui::Image::new((tex.id(), draw_sz))
                                                                                .corner_radius(CornerRadius::same(6))
                                                                                .sense(egui::Sense::click()),
                                                                        )
                                                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                                        .on_hover_text("Click to enlarge, pinch/scroll to zoom, or edit")
                                                                        .clicked()
                                                                    {
                                                                        open_chat_lb = Some((img.id, false));
                                                                    }
                                                                    ui.add_space(3.0);
                                                                    ui.horizontal(|ui| {
                                                                        ui.label(
                                                                            RichText::new(format!(
                                                                                "{px_w}x{px_h} · {} KB",
                                                                                (img.bytes + 1023) / 1024
                                                                            ))
                                                                            .small()
                                                                            .color(p.text_dim),
                                                                        );
                                                                        let edit_btn = egui::Button::new(RichText::new("Edit").small().color(accent))
                                                                            .fill(p.card_raised)
                                                                            .stroke(Stroke::new(1.0_f32, p.line))
                                                                            .corner_radius(CornerRadius::same(6));
                                                                        if ui
                                                                            .add(edit_btn)
                                                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                                            .on_hover_text("Open lightbox to edit this image in RAM (zero disk)")
                                                                            .clicked()
                                                                        {
                                                                            open_chat_lb = Some((img.id, true));
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                    } else {
                                                        ui.label(RichText::new(format!("[image attached: {} ({} KB)]", img.name, (img.bytes + 1023) / 1024)).small().color(GOOD));
                                                    }
                                                }
                                            });
                                        }
                                        if !is_user && !msg.reasoning.is_empty() {
                                            ui.add_space(4.0);
                                            let open = self.expanded_thoughts.contains(&idx);
                                            let secs = (msg.thought_ms as f32) / 1000.0;
                                            let label = if is_last_assistant && self.streaming && msg.content.is_empty() {
                                                format!("Thinking ({secs:.1}s)...")
                                            } else if secs >= 0.1 {
                                                format!("Thought for {secs:.1}s")
                                            } else {
                                                "Thought".to_string()
                                            };
                                            let head_resp = ui
                                                .horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 5.0;
                                                    ui.label(RichText::new(label).small().color(p.text_dim));
                                                    let (ch_r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                                                    if open {
                                                        paint_chevron(ui.painter(), ch_r.center(), false, p.text_dim);
                                                    } else {
                                                        paint_chevron_right(ui.painter(), ch_r.center(), p.text_dim);
                                                    }
                                                })
                                                .response
                                                .interact(egui::Sense::click());
                                            if head_resp
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text("Click to expand or collapse the model's reasoning trace")
                                                .clicked()
                                            {
                                                if open {
                                                    self.expanded_thoughts.remove(&idx);
                                                } else {
                                                    self.expanded_thoughts.insert(idx);
                                                }
                                            }
                                            if open {
                                                egui::Frame::NONE
                                                    .fill(p.panel)
                                                    .stroke(Stroke::new(1.0_f32, p.line))
                                                    .corner_radius(CornerRadius::same(8))
                                                    .inner_margin(Margin::symmetric(10, 8))
                                                    .show(ui, |ui| {
                                                        ui.add(egui::Label::new(RichText::new(&msg.reasoning).small().color(p.text_dim)).wrap().selectable(true));
                                                    });
                                            }
                                        }
                                        ui.add_space(4.0);
                                        if is_user {
                                            ui.add(egui::Label::new(RichText::new(&msg.content).color(p.text)).wrap().selectable(true));
                                        } else {
                                            let base_sz = 13.5 * self.text_scale;
                                            let mut copy_status = String::new();
                                            md::render_markdown(
                                                ui,
                                                &msg.content,
                                                base_sz,
                                                p.text,
                                                p.text_dim,
                                                p.bg,
                                                p.line,
                                                accent,
                                                &mut copy_status,
                                            );
                                            if !copy_status.is_empty() {
                                                self.status = copy_status;
                                            }
                                        }
                                        if !is_user {
                                            if is_last_assistant && self.streaming {
                                                ui.add_space(4.0);
                                                ui.label(RichText::new("streaming...").small().color(p.text_dim));
                                            } else if !msg.meta.is_empty() {
                                                ui.add_space(4.0);
                                                ui.label(RichText::new(&msg.meta).small().color(p.text_dim));
                                            }
                                        }
                                    });
                                ui.add_space(10.0);
                            }
                        });
                    });
                    if let Some(u_idx) = edit_user_idx {
                        self.bump_chat_gen();
                        shred_string(&mut self.composer);
                        if let Some(u_msg) = self.messages.get(u_idx) {
                            self.composer = u_msg.content.clone();
                        }
                        while self.messages.len() > u_idx {
                            if let Some(mut popped) = self.messages.pop() {
                                popped.shred();
                            }
                        }
                        self.kept_indices.retain(|&k| k < u_idx);
                        self.expanded_thoughts.retain(|&k| k < u_idx);
                        if let Some(lb_id) = self.lightbox.as_ref().map(|lb| lb.image_id) {
                            if self.find_image_by_id(lb_id).is_none() {
                                self.close_lightbox();
                            }
                        }
                        self.request_composer_focus = true;
                    }
                    if let Some((img_id, edit_open)) = open_chat_lb {
                        self.open_lightbox(img_id, edit_open);
                    }
                    if regen_clicked {
                        self.regenerate_last();
                    }
                });
            });

        // Floating composer popovers (+ Add Context, Model & Thinking, Permission Mode)
        if self.popover != Popover::None {
            let screen = ctx.screen_rect();
            let mut close_pop = false;
            egui::Area::new(egui::Id::new("popover_dismiss"))
                .order(egui::Order::Middle)
                .fixed_pos(screen.min)
                .show(ctx, |ui| {
                    if ui.allocate_response(screen.size(), egui::Sense::click()).clicked() {
                        close_pop = true;
                    }
                });

            let (pop_w, pop_x) = match self.popover {
                Popover::Context => (250.0_f32, self.popover_anchor.x.clamp(12.0, (screen.right() - 266.0).max(12.0))),
                Popover::Model => (275.0_f32, self.popover_anchor.x.clamp(12.0, (screen.right() - 291.0).max(12.0))),
                Popover::Perm => (290.0_f32, (self.popover_anchor.x - 290.0).clamp(12.0, (screen.right() - 306.0).max(12.0))),
                Popover::None => (220.0_f32, 12.0),
            };
            let anchor_y = self.popover_anchor.y;

            egui::Area::new(egui::Id::new("composer_popover"))
                .order(egui::Order::Foreground)
                .pivot(egui::Align2::LEFT_BOTTOM)
                .fixed_pos(egui::pos2(pop_x, anchor_y))
                .show(ctx, |ui| {
                    egui::Frame::NONE
                        .fill(p.panel)
                        .stroke(Stroke::new(1.0_f32, p.line))
                        .corner_radius(CornerRadius::same(10))
                        .shadow(egui::epaint::Shadow {
                            offset: [0, 8],
                            blur: 24,
                            spread: 0,
                            color: Color32::from_black_alpha(150),
                        })
                        .inner_margin(Margin::symmetric(8, 8))
                        .show(ui, |ui| {
                            ui.set_width(pop_w);
                            match self.popover {
                                Popover::Context => {
                                    ui.label(RichText::new("Add Context").small().color(p.text_dim));
                                    ui.add_space(4.0);
                                    let click_row = |ui: &mut egui::Ui, title: &str, sub: &str| {
                                        let r = egui::Frame::NONE
                                            .fill(Color32::TRANSPARENT)
                                            .corner_radius(CornerRadius::same(7))
                                            .inner_margin(Margin::symmetric(8, 6))
                                            .show(ui, |ui| {
                                                ui.set_width(pop_w - 16.0);
                                                ui.vertical(|ui| {
                                                    ui.label(RichText::new(title).strong().color(p.text));
                                                    ui.label(RichText::new(sub).small().color(p.text_dim));
                                                });
                                            })
                                            .response
                                            .interact(egui::Sense::click());
                                        if r.hovered() {
                                            ui.painter().rect_filled(r.rect, CornerRadius::same(7), Color32::from_white_alpha(12));
                                        }
                                        r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
                                    };
                                    if click_row(ui, "Attach file", "PNG, JPG, CSV, JSON, TXT (RAM only)") {
                                        close_pop = true;
                                        if let Some(path) = pick_file_dialog() {
                                            self.attach_path(&path);
                                        }
                                    }
                                    if click_row(ui, "Capture live screen (Sight)", "Snap desktop or game strictly in RAM (0 disk files, Ctrl+Shift+S)") {
                                        close_pop = true;
                                        let id = self.next_img_id;
                                        self.next_img_id += 1;
                                        let shred_gen = self.shred_gen;
                                        let tx = self.tx.clone();
                                        self.status = "Capturing live screen frame strictly in RAM (0 disk writes)...".to_string();
                                        std::thread::spawn(move || {
                                            let result = capture_screen_in_ram_burner(id);
                                            tx.send(WorkerEvent::ScreenSightCaptured { shred_gen, result });
                                        });
                                    }
                                    let folder_title = match &self.work_dir {
                                        Some(d) => format!("Close folder ({})", d.file_name().and_then(|n| n.to_str()).unwrap_or("folder")),
                                        None => "Open folder for AI".to_string(),
                                    };
                                    let folder_sub = if self.work_dir.is_some() {
                                        "Turn off local file read/edit tools"
                                    } else {
                                        "Let AI read or edit files inside one folder you pick"
                                    };
                                    if click_row(ui, &folder_title, folder_sub) {
                                        close_pop = true;
                                        if self.work_dir.is_some() {
                                            self.work_dir = None;
                                            self.pending_approval = None;
                                            self.status = "Folder closed. File tools off.".to_string();
                                        } else if let Some(dir) = pick_folder_dialog() {
                                            self.status = format!("Folder open for AI: {} (RAM-only Undo).", dir.display());
                                            self.work_dir = Some(dir);
                                        }
                                    }
                                }
                                Popover::Model => {
                                    ui.label(RichText::new("Model").small().color(p.text_dim));
                                    ui.add_space(4.0);
                                    if !self.model_choices.is_empty() {
                                        for c in self.model_choices.clone() {
                                            let is_active = self.selected_model == c.alias || self.selected_model == c.id;
                                            let armed = self.confirm_switch_id.as_deref() == Some(c.id.as_str());
                                            let row_bg = if armed {
                                                DANGER_FILL
                                            } else if is_active {
                                                p.card_raised
                                            } else {
                                                Color32::TRANSPARENT
                                            };
                                            let row = egui::Frame::NONE
                                                .fill(row_bg)
                                                .corner_radius(CornerRadius::same(7))
                                                .inner_margin(Margin::symmetric(8, 5))
                                                .show(ui, |ui| {
                                                    ui.set_width(pop_w - 16.0);
                                                    ui.vertical(|ui| {
                                                        ui.horizontal(|ui| {
                                                            let title = if armed { format!("Click again: load {}", c.label) } else { c.label.clone() };
                                                            ui.label(RichText::new(title).strong().color(if armed { Color32::WHITE } else { p.text }));
                                                            if c.vision && !armed {
                                                                ui.label(RichText::new("Vision").small().color(GOOD));
                                                            }
                                                            if is_active && !armed {
                                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                    let (ck, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                                                                    paint_check(ui.painter(), ck.center(), accent);
                                                                });
                                                            }
                                                        });
                                                        if !c.note.is_empty() {
                                                            ui.label(RichText::new(&c.note).small().color(if armed { Color32::from_rgb(245, 220, 225) } else { p.text_dim }));
                                                        }
                                                    });
                                                })
                                                .response
                                                .interact(egui::Sense::click());
                                            if row.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !is_active {
                                                self.request_model_switch(c.id, c.label);
                                            }
                                            ui.add_space(2.0);
                                        }
                                    } else if self.models.is_empty() {
                                        ui.label(RichText::new("No local models detected yet.").small().color(p.text_dim));
                                    } else {
                                        for m in self.models.clone() {
                                            let selected = self.selected_model == m;
                                            let row = egui::Frame::NONE
                                                .fill(if selected { p.card_raised } else { Color32::TRANSPARENT })
                                                .corner_radius(CornerRadius::same(7))
                                                .inner_margin(Margin::symmetric(8, 5))
                                                .show(ui, |ui| {
                                                    ui.set_width(pop_w - 16.0);
                                                    ui.horizontal(|ui| {
                                                        ui.label(RichText::new(&m).color(p.text));
                                                        if selected {
                                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                let (ck, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                                                                paint_check(ui.painter(), ck.center(), accent);
                                                            });
                                                        }
                                                    });
                                                })
                                                .response
                                                .interact(egui::Sense::click());
                                            if row.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                                self.selected_model = m;
                                                close_pop = true;
                                            }
                                        }
                                    }
                                    ui.add_space(4.0);
                                    ui.separator();
                                    ui.add_space(4.0);
                                    let think_row = egui::Frame::NONE
                                        .fill(if self.thinking { p.card_raised } else { Color32::TRANSPARENT })
                                        .corner_radius(CornerRadius::same(7))
                                        .inner_margin(Margin::symmetric(8, 5))
                                        .show(ui, |ui| {
                                            ui.set_width(pop_w - 16.0);
                                            ui.horizontal(|ui| {
                                                ui.vertical(|ui| {
                                                    ui.label(RichText::new("Deep thinking").strong().color(if self.thinking { accent } else { p.text }));
                                                    ui.label(RichText::new("Step-by-step reasoning before answering").small().color(p.text_dim));
                                                });
                                                if self.thinking {
                                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                        let (ck, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                                                        paint_check(ui.painter(), ck.center(), accent);
                                                    });
                                                }
                                            });
                                        })
                                        .response
                                        .interact(egui::Sense::click());
                                    if think_row.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                        self.thinking = !self.thinking;
                                    }
                                    ui.add_space(4.0);
                                    ui.separator();
                                    ui.add_space(3.0);
                                    if ui
                                        .add_sized([pop_w, 26.0], egui::Button::new(RichText::new("Switch server / API key...").small().color(p.text_dim)).fill(Color32::TRANSPARENT).corner_radius(CornerRadius::same(7)))
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        close_pop = true;
                                        self.settings_tab = SettingsTab::Models;
                                        self.settings_open = true;
                                    }
                                }
                                Popover::Perm => {
                                    ui.label(RichText::new("Folder Permissions").small().color(p.text_dim));
                                    ui.add_space(4.0);
                                    for (mode, title, desc, bang) in [
                                        (PermMode::Ask, "Ask writes", "Read files freely; ask before editing or creating.", false),
                                        (PermMode::Auto, "Auto writes", "Edit files inside your open folder automatically (RAM Undo).", true),
                                        (PermMode::Plan, "Plan (read-only)", "Inspect files only; never modify anything.", false),
                                    ] {
                                        let active = self.perm_mode == mode;
                                        let row = egui::Frame::NONE
                                            .fill(if active { p.card_raised } else { Color32::TRANSPARENT })
                                            .corner_radius(CornerRadius::same(7))
                                            .inner_margin(Margin::symmetric(8, 6))
                                            .show(ui, |ui| {
                                                ui.set_width(pop_w - 16.0);
                                                ui.horizontal(|ui| {
                                                    let (sh, _) = ui.allocate_exact_size(egui::vec2(15.0, 15.0), egui::Sense::hover());
                                                    paint_shield(ui.painter(), sh.center(), if active { accent } else { p.text_dim }, bang);
                                                    ui.vertical(|ui| {
                                                        ui.label(RichText::new(title).strong().color(p.text));
                                                        ui.label(RichText::new(desc).small().color(p.text_dim));
                                                    });
                                                    if active {
                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                            let (ck, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                                                            paint_check(ui.painter(), ck.center(), accent);
                                                        });
                                                    }
                                                });
                                            })
                                            .response
                                            .interact(egui::Sense::click());
                                        if row.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                            self.perm_mode = mode;
                                            close_pop = true;
                                        }
                                    }
                                }
                                Popover::None => {}
                            }
                        });
                });
            if close_pop {
                self.popover = Popover::None;
            }
        }

        // Centered floating Settings Modal (strict vertical stacking inside both panes - zero overflow!)
        if self.settings_open {
            let screen = ctx.screen_rect();
            let mut close_settings = false;
            egui::Area::new(egui::Id::new("settings_backdrop"))
                .order(egui::Order::Foreground)
                .fixed_pos(screen.min)
                .show(ctx, |ui| {
                    let resp = ui.allocate_response(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(0, 0, 0, 172));
                    if resp.clicked() {
                        close_settings = true;
                    }
                });

            let modal_w = (screen.width() - 80.0).clamp(540.0, 680.0);
            let modal_h = (screen.height() - 96.0).clamp(380.0, 470.0);
            let side_w = 164.0_f32;
            let right_w = modal_w - side_w - 44.0;
            egui::Area::new(egui::Id::new("settings_modal"))
                .order(egui::Order::Tooltip)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(ctx, |ui| {
                    egui::Frame::NONE
                        .fill(p.panel)
                        .stroke(Stroke::new(1.0_f32, p.line))
                        .corner_radius(CornerRadius::same(12))
                        .shadow(egui::epaint::Shadow {
                            offset: [0, 12],
                            blur: 36,
                            spread: 0,
                            color: Color32::from_black_alpha(190),
                        })
                        .inner_margin(Margin::same(0))
                        .show(ui, |ui| {
                            ui.set_width(modal_w);
                            ui.set_height(modal_h);
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;

                                // Left category sidebar (explicit vertical layout!)
                                egui::Frame::NONE
                                    .fill(p.bg)
                                    .corner_radius(CornerRadius { nw: 12, sw: 12, ne: 0, se: 0 })
                                    .inner_margin(Margin::symmetric(12, 16))
                                    .show(ui, |ui| {
                                        ui.vertical(|ui| {
                                            ui.set_width(side_w - 24.0);
                                            ui.set_min_height(modal_h - 32.0);
                                            ui.label(RichText::new("Settings").small().strong().color(p.text_dim));
                                            ui.add_space(10.0);
                                            for (tab, label) in [
                                                (SettingsTab::General, "General"),
                                                (SettingsTab::Appearance, "Appearance"),
                                                (SettingsTab::Models, "Models & Server"),
                                                (SettingsTab::Privacy, "Privacy & Burner"),
                                                (SettingsTab::Shortcuts, "Shortcuts"),
                                            ] {
                                                let active = self.settings_tab == tab;
                                                let btn = egui::Button::new(RichText::new(label).color(if active { p.text } else { p.text_dim }))
                                                    .fill(if active { p.card_raised } else { Color32::TRANSPARENT })
                                                    .corner_radius(CornerRadius::same(7))
                                                    .min_size(egui::vec2(side_w - 24.0, 28.0));
                                                if ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                                    self.settings_tab = tab;
                                                }
                                                ui.add_space(2.0);
                                            }
                                            ui.add_space(16.0);
                                            ui.label(RichText::new("RAM-only settings.\nNothing touches disk.").small().color(Color32::from_rgb(112, 122, 138)));
                                        });
                                    });

                                // Subtle vertical divider
                                let (div_r, _) = ui.allocate_exact_size(egui::vec2(1.0, modal_h), egui::Sense::hover());
                                ui.painter().rect_filled(div_r, 0.0, p.line);

                                // Right content pane (explicit vertical layout!)
                                egui::Frame::NONE
                                    .inner_margin(Margin::symmetric(20, 16))
                                    .show(ui, |ui| {
                                        ui.vertical(|ui| {
                                            ui.set_width(right_w);
                                            ui.set_min_height(modal_h - 32.0);

                                            ui.horizontal(|ui| {
                                                let heading = match self.settings_tab {
                                                    SettingsTab::General => "General",
                                                    SettingsTab::Appearance => "Appearance",
                                                    SettingsTab::Models => "Models & Server",
                                                    SettingsTab::Privacy => "Privacy & Burner",
                                                    SettingsTab::Shortcuts => "Shortcuts",
                                                };
                                                ui.label(RichText::new(heading).strong().size(17.0).color(p.text));
                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                    let (xr, xresp) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::click());
                                                    if xresp.hovered() {
                                                        ui.painter().rect_filled(xr, CornerRadius::same(6), p.card_raised);
                                                    }
                                                    paint_close_x(ui.painter(), xr.center(), if xresp.hovered() { p.text } else { p.text_dim });
                                                    if xresp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Close (Esc)").clicked() {
                                                        close_settings = true;
                                                    }
                                                });
                                            });
                                            ui.add_space(12.0);

                                            egui::ScrollArea::vertical().max_height(modal_h - 76.0).show(ui, |ui| {
                                                ui.vertical(|ui| {
                                                    ui.set_width(right_w);
                                                    match self.settings_tab {
                                                        SettingsTab::General => {
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.horizontal(|ui| {
                                                                    ui.vertical(|ui| {
                                                                        ui.label(RichText::new("Send message").strong().color(p.text));
                                                                        ui.label(RichText::new("Choose which key sends in the composer.").small().color(p.text_dim));
                                                                    });
                                                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                        for (ctrl, label) in [(true, "Ctrl+Enter"), (false, "Enter")] {
                                                                            let active = self.ctrl_enter_send == ctrl;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.ctrl_enter_send = ctrl;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.horizontal(|ui| {
                                                                    ui.vertical(|ui| {
                                                                        ui.label(RichText::new("Auto-compact context").strong().color(p.text));
                                                                        ui.label(RichText::new("Summarize older messages in RAM at 80% full.").small().color(p.text_dim));
                                                                    });
                                                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                        let b = egui::Button::new(RichText::new(if self.auto_compact { "On" } else { "Off" }).small().color(if self.auto_compact { GOOD } else { p.text_dim }))
                                                                            .fill(p.bg)
                                                                            .stroke(Stroke::new(1.0_f32, if self.auto_compact { GOOD } else { p.line }))
                                                                            .corner_radius(CornerRadius::same(7));
                                                                        if ui.add(b).clicked() {
                                                                            self.auto_compact = !self.auto_compact;
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Dictation engine (Ctrl+M)").strong().color(p.text));
                                                                    ui.label(RichText::new("Windows 11 Neural (Win+H) is much more accurate; SAPI 5 is air-gapped.").small().color(p.text_dim));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (eng, label) in [
                                                                            (DictationEngine::Win11Neural, "Win 11 Neural (Win+H)"),
                                                                            (DictationEngine::OfflineSapi, "Offline SAPI 5"),
                                                                        ] {
                                                                            let active = self.dictation_engine == eng;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.dictation_engine = eng;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new(format!("Creativity (Temperature: {:.2})", self.temperature)).strong().color(p.text));
                                                                    ui.label(RichText::new("Precise for code and facts; Creative for brainstorming.").small().color(p.text_dim));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (val, label) in [(0.2_f32, "Precise (0.2)"), (0.7_f32, "Balanced (0.7)"), (1.0_f32, "Creative (1.0)")] {
                                                                            let active = (self.temperature - val).abs() < 0.05;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.temperature = val;
                                                                            }
                                                                        }
                                                                    });
                                                                    ui.add_space(4.0);
                                                                    ui.add(egui::Slider::new(&mut self.temperature, 0.0..=1.2).show_value(false));
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("System prompt").strong().color(p.text));
                                                                    ui.add_space(6.0);
                                                                    ui.add(egui::TextEdit::multiline(&mut self.system_prompt).desired_rows(4).desired_width(ui.available_width()));
                                                                });
                                                            });
                                                        }
                                                        SettingsTab::Appearance => {
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Theme").strong().color(p.text));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (kind, label) in [(ThemeKind::Night, "Night"), (ThemeKind::Dusk, "Dusk"), (ThemeKind::Contrast, "Contrast")] {
                                                                            let active = self.theme == kind;
                                                                            let b = egui::Button::new(RichText::new(label).color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.theme = kind;
                                                                                theme_dirty = true;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Accent colour").strong().color(p.text));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (idx, (name, col)) in ACCENTS.iter().enumerate() {
                                                                            let (rect, resp) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::click());
                                                                            ui.painter().circle_filled(rect.center(), 9.0, *col);
                                                                            if self.accent_idx == idx {
                                                                                ui.painter().circle_stroke(rect.center(), 11.5, Stroke::new(1.6_f32, p.text));
                                                                            }
                                                                            if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(*name).clicked() {
                                                                                self.accent_idx = idx;
                                                                                theme_dirty = true;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Text size").strong().color(p.text));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (scale, label) in [(0.85_f32, "85%"), (1.0_f32, "100%"), (1.15_f32, "115%"), (1.30_f32, "130%")] {
                                                                            let active = (self.text_scale - scale).abs() < 0.01;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.text_scale = scale;
                                                                                theme_dirty = true;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Chat width").strong().color(p.text));
                                                                    ui.label(RichText::new("Control how much of the window width messages and the composer use.").small().color(p.text_dim));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (w, label) in [
                                                                            (LayoutWidth::Compact, "Compact (760px)"),
                                                                            (LayoutWidth::Wide, "Wide (980px)"),
                                                                            (LayoutWidth::Full, "Full width"),
                                                                        ] {
                                                                            let active = self.layout_width == w;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.layout_width = w;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                        }
                                                        SettingsTab::Models => {
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Local OpenAI-compatible server").strong().color(p.text));
                                                                    ui.label(RichText::new("Works with llama-server, Ollama, or LM Studio.").small().color(p.text_dim));
                                                                    ui.add_space(8.0);
                                                                    ui.horizontal_wrapped(|ui| {
                                                                        for (label, url) in self.live_servers.clone() {
                                                                            let active = self.endpoint.trim_end_matches('/') == url.trim_end_matches('/');
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { GOOD } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { GOOD } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).on_hover_text(&url).clicked() {
                                                                                self.endpoint = url;
                                                                                self.refresh_models();
                                                                            }
                                                                        }
                                                                        let scan_b = egui::Button::new(RichText::new("Scan local servers").small().color(p.text_dim))
                                                                            .fill(p.bg)
                                                                            .stroke(Stroke::new(1.0_f32, p.line))
                                                                            .corner_radius(CornerRadius::same(7));
                                                                        if ui.add(scan_b).on_hover_text("Auto-detect running llama-server, Ollama, or LM Studio").clicked() {
                                                                            self.scan_servers();
                                                                        }
                                                                    });
                                                                    ui.add_space(8.0);
                                                                    ui.label(RichText::new("Server URL").small().color(p.text_dim));
                                                                    ui.add(egui::TextEdit::singleline(&mut self.endpoint).desired_width(ui.available_width()));
                                                                    ui.add_space(8.0);
                                                                    ui.label(RichText::new("Bearer API Key (optional)").small().color(p.text_dim));
                                                                    ui.add(egui::TextEdit::singleline(&mut self.api_key).password(true).desired_width(ui.available_width()).hint_text("optional"));
                                                                    ui.add_space(8.0);
                                                                    ui.label(RichText::new("Available models").small().color(p.text_dim));
                                                                    if !self.model_choices.is_empty() {
                                                                        ui.horizontal_wrapped(|ui| {
                                                                            for c in self.model_choices.clone() {
                                                                                let active = self.selected_model == c.alias || self.selected_model == c.id;
                                                                                let armed = self.confirm_switch_id.as_deref() == Some(c.id.as_str());
                                                                                let txt = if armed { format!("Click again: {}", c.label) } else { c.label.clone() };
                                                                                let b = egui::Button::new(RichText::new(txt).small().color(if armed { Color32::WHITE } else if active { accent } else { p.text }))
                                                                                    .fill(if armed { DANGER_FILL } else if active { p.card_raised } else { p.bg })
                                                                                    .stroke(Stroke::new(1.0_f32, if armed { DANGER_FILL } else if active { accent } else { p.line }))
                                                                                    .corner_radius(CornerRadius::same(7));
                                                                                if ui.add(b).on_hover_text(&c.note).clicked() && !active {
                                                                                    self.request_model_switch(c.id, c.label);
                                                                                }
                                                                            }
                                                                        });
                                                                        ui.add_space(4.0);
                                                                    } else if !self.models.is_empty() {
                                                                        ui.horizontal_wrapped(|ui| {
                                                                            for m in self.models.clone() {
                                                                                let active = self.selected_model == m;
                                                                                let b = egui::Button::new(RichText::new(&m).small().color(if active { accent } else { p.text }))
                                                                                    .fill(if active { p.card_raised } else { p.bg })
                                                                                    .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                    .corner_radius(CornerRadius::same(7));
                                                                                if ui.add(b).clicked() {
                                                                                    self.selected_model = m;
                                                                                }
                                                                            }
                                                                        });
                                                                        ui.add_space(4.0);
                                                                    }
                                                                    ui.add(egui::TextEdit::singleline(&mut self.selected_model).desired_width(ui.available_width()).hint_text("model id"));
                                                                    ui.add_space(10.0);
                                                                    ui.horizontal(|ui| {
                                                                        if ui.add(egui::Button::new("Connect & Refresh").fill(p.btn).corner_radius(CornerRadius::same(7))).clicked() {
                                                                            self.refresh_models();
                                                                        }
                                                                        let st = if self.connected { format!("Connected ({})", self.selected_model) } else { "Offline".to_string() };
                                                                        ui.label(RichText::new(st).small().color(if self.connected { GOOD } else { p.text_dim }));
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new(format!("Context window (live server: {}K)", self.server_ctx / 1024)).strong().color(p.text));
                                                                    ui.label(RichText::new("Auto uses the server limit. Overrides send num_ctx to Ollama (llama-server sets this at launch).").small().color(p.text_dim));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal_wrapped(|ui| {
                                                                        for (val, label) in [
                                                                            (None, "Auto"),
                                                                            (Some(8192), "8K"),
                                                                            (Some(16384), "16K"),
                                                                            (Some(32768), "32K"),
                                                                            (Some(65536), "64K"),
                                                                            (Some(131072), "128K"),
                                                                        ] {
                                                                            let active = self.ctx_override == val;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.ctx_override = val;
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    let adv_resp = ui
                                                                        .horizontal(|ui| {
                                                                            let (ch_r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                                                                            if self.advanced_endpoints_open {
                                                                                paint_chevron(ui.painter(), ch_r.center(), false, p.text_dim);
                                                                            } else {
                                                                                paint_chevron_right(ui.painter(), ch_r.center(), p.text_dim);
                                                                            }
                                                                            ui.label(RichText::new("Advanced local endpoints (optional Whisper / Image server)").strong().color(p.text));
                                                                        })
                                                                        .response
                                                                        .interact(egui::Sense::click());
                                                                    if adv_resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                                                        self.advanced_endpoints_open = !self.advanced_endpoints_open;
                                                                    }
                                                                    if self.advanced_endpoints_open {
                                                                        ui.add_space(8.0);
                                                                        ui.label(RichText::new("Local Whisper speech server (records mic into RAM with zero Windows popup)").small().color(p.text_dim));
                                                                        ui.horizontal(|ui| {
                                                                            ui.add(egui::TextEdit::singleline(&mut self.whisper_url).desired_width(ui.available_width() - 64.0).hint_text("http://127.0.0.1:8178"));
                                                                            if ui.add(egui::Button::new("Test").fill(p.btn).corner_radius(CornerRadius::same(7))).clicked() {
                                                                                let u = self.whisper_url.clone();
                                                                                self.test_optional_endpoint("whisper", u);
                                                                            }
                                                                        });
                                                                        if let Some((ok, note)) = &self.whisper_test_note {
                                                                            ui.label(RichText::new(note).small().color(if *ok { GOOD } else { Color32::from_rgb(235, 92, 118) }));
                                                                        }
                                                                        ui.add_space(8.0);
                                                                        ui.label(RichText::new("Local OpenAI-compatible Image server (/v1/images/generations & /v1/images/edits in RAM)").small().color(p.text_dim));
                                                                        ui.horizontal(|ui| {
                                                                            ui.add(egui::TextEdit::singleline(&mut self.image_server_url).desired_width(ui.available_width() - 64.0).hint_text("http://127.0.0.1:7860"));
                                                                            if ui.add(egui::Button::new("Test").fill(p.btn).corner_radius(CornerRadius::same(7))).clicked() {
                                                                                let u = self.image_server_url.clone();
                                                                                self.test_optional_endpoint("image", u);
                                                                            }
                                                                        });
                                                                        if let Some((ok, note)) = &self.image_test_note {
                                                                            ui.label(RichText::new(note).small().color(if *ok { GOOD } else { Color32::from_rgb(235, 92, 118) }));
                                                                        }
                                                                    }
                                                                });
                                                            });
                                                        }
                                                        SettingsTab::Privacy => {
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.horizontal(|ui| {
                                                                        ui.vertical(|ui| {
                                                                            ui.label(RichText::new("Live RAM wipe verification").strong().color(p.text));
                                                                            ui.label(RichText::new("Plants 4 secret heap canaries, shreds them, and scans all committed Win32 RAM pages.").small().color(p.text_dim));
                                                                        });
                                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                            let lbl = if self.shred_drill_running { "Scanning..." } else { "Verify RAM Wipe" };
                                                                            let b = egui::Button::new(RichText::new(lbl).small().strong().color(Color32::BLACK))
                                                                                .fill(GOOD)
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add_enabled(!self.shred_drill_running, b).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                                                                self.trigger_shred_drill();
                                                                            }
                                                                        });
                                                                    });
                                                                    if let Some(rep) = &self.shred_drill_report {
                                                                        ui.add_space(6.0);
                                                                        let col = if rep.ok { GOOD } else { Color32::from_rgb(235, 92, 118) };
                                                                        let msg = format!(
                                                                            "PID {} | {} live copies planted -> {} remaining after shred across {:.1} MB ({} regions) in {} ms",
                                                                            rep.pid, rep.copies_before, rep.copies_after, rep.scanned_mb, rep.regions_scanned, rep.elapsed_ms
                                                                        );
                                                                        ui.label(RichText::new(msg).small().color(col));
                                                                    }
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.horizontal(|ui| {
                                                                    ui.vertical(|ui| {
                                                                        ui.label(RichText::new("Screen capture protection").strong().color(p.text));
                                                                        ui.label(RichText::new("Hides window from OBS, screenshots, and Recall.").small().color(p.text_dim));
                                                                    });
                                                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                        let b = egui::Button::new(RichText::new(if self.capture_hidden { "Hidden" } else { "Visible" }).small().color(if self.capture_hidden { GOOD } else { p.text }))
                                                                            .fill(p.bg)
                                                                            .stroke(Stroke::new(1.0_f32, if self.capture_hidden { GOOD } else { p.line }))
                                                                            .corner_radius(CornerRadius::same(7));
                                                                        if ui.add(b).clicked() {
                                                                            self.capture_hidden = !self.capture_hidden;
                                                                            self.capture_applied = false;
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Idle auto-shred").strong().color(p.text));
                                                                    ui.label(RichText::new("Automatically zero RAM and flush the server slot when idle.").small().color(p.text_dim));
                                                                    ui.add_space(6.0);
                                                                    ui.horizontal(|ui| {
                                                                        for (mins, label) in [(0_u64, "Off"), (5_u64, "5 min"), (15_u64, "15 min")] {
                                                                            let active = self.idle_shred_mins == mins;
                                                                            let b = egui::Button::new(RichText::new(label).small().color(if active { accent } else { p.text }))
                                                                                .fill(if active { p.card_raised } else { p.bg })
                                                                                .stroke(Stroke::new(1.0_f32, if active { accent } else { p.line }))
                                                                                .corner_radius(CornerRadius::same(7));
                                                                            if ui.add(b).clicked() {
                                                                                self.idle_shred_mins = mins;
                                                                                self.last_activity = Instant::now();
                                                                            }
                                                                        }
                                                                    });
                                                                });
                                                            });
                                                            ui.add_space(8.0);
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    ui.label(RichText::new("Memory, voice & clipboard").strong().color(p.text));
                                                                    ui.add_space(4.0);
                                                                    let voice_truth = if !self.whisper_url.trim().is_empty() {
                                                                        "Dictation uses your local Whisper endpoint in RAM with zero cloud upload."
                                                                    } else if self.dictation_engine == DictationEngine::Win11Neural {
                                                                        "Read-aloud TTS runs locally offline; Win+H Voice Typing uses Windows 11 speech settings (switch to Offline SAPI 5 in General for 100% air-gapped mic)."
                                                                    } else {
                                                                        "Both dictation (Offline SAPI 5) and read-aloud TTS run 100% locally with zero cloud upload."
                                                                    };
                                                                    ui.label(
                                                                        RichText::new(format!(
                                                                            "Zero-on-free allocator active. {voice_truth} Private Copy skips Win+V history and Cloud sync."
                                                                        ))
                                                                        .small()
                                                                        .color(p.text_dim),
                                                                    );
                                                                });
                                                            });
                                                        }
                                                        SettingsTab::Shortcuts => {
                                                            egui::Frame::NONE.fill(p.card).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(9)).inner_margin(Margin::same(12)).show(ui, |ui| {
                                                                ui.vertical(|ui| {
                                                                    for (keys, desc) in [
                                                                        ("Enter / Ctrl+Enter", "Send message (configurable in General)"),
                                                                        ("Shift + Enter", "Insert a new line"),
                                                                        ("Ctrl + V", "Paste text or a screenshot into RAM"),
                                                                        ("Ctrl + M", "Dictate into composer (engine selected in General)"),
                                                                        ("Esc", "Close modal/popover or stop streaming"),
                                                                        ("Ctrl + Shift + Del", "Shred RAM, Undo stack, clipboard & server slot"),
                                                                        ("Lightbox zoom / pan", "Pinch, Ctrl+Scroll, wheel to zoom; drag to pan"),
                                                                        ("Drag & drop", "Attach PNG/JPG/CSV/JSON/TXT into RAM"),
                                                                    ] {
                                                                        ui.horizontal(|ui| {
                                                                            ui.label(RichText::new(keys).strong().color(p.text));
                                                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                                ui.label(RichText::new(desc).small().color(p.text_dim));
                                                                            });
                                                                        });
                                                                        ui.add_space(5.0);
                                                                    }
                                                                });
                                                            });
                                                        }
                                                    }
                                                });
                                            });
                                        });
                                    });
                            });
                        });
                });
            if close_settings {
                self.settings_open = false;
            }
        }

        if theme_dirty {
            apply_theme(ctx, self.theme, self.accent(), self.text_scale);
        }

        if let Some(lb_id) = self.lightbox.as_ref().map(|lb| lb.image_id) {
            if let Some((tex_id, px_size, tex_sz)) = self.textures.get(&lb_id).map(|t| (t.id(), t.size(), t.size_vec2())) {
                let (img_name, img_kb) = self
                    .find_image_by_id(lb_id)
                    .map(|img| (img.name.clone(), (img.bytes + 1023) / 1024))
                    .unwrap_or_else(|| (format!("ram-image-{lb_id}"), 0));
                let mut close_lb = false;
                let mut trigger_edit = false;
                let has_image_server = !self.image_server_url.trim().is_empty();
                let is_editing = self.editing_image;
                let screen = ctx.screen_rect();

                let bottom_is_edit_drawer = self.lightbox.as_ref().map(|lb| lb.edit_open).unwrap_or(false);
                let top_bar_h = 48.0_f32;
                let bottom_bar_h = if bottom_is_edit_drawer { 104.0_f32 } else { 36.0_f32 };
                let top_rect = egui::Rect::from_min_max(
                    screen.min,
                    egui::pos2(screen.max.x, (screen.min.y + top_bar_h).min(screen.max.y)),
                );
                let bottom_rect = egui::Rect::from_min_max(
                    egui::pos2(screen.min.x, (screen.max.y - bottom_bar_h).max(top_rect.max.y)),
                    screen.max,
                );
                let canvas_rect = egui::Rect::from_min_max(
                    egui::pos2(screen.min.x, top_rect.max.y),
                    egui::pos2(screen.max.x, bottom_rect.min.y),
                );
                let avail_w = (canvas_rect.width() - 48.0).max(120.0);
                let avail_h = (canvas_rect.height() - 32.0).max(120.0);
                let fit_scale = (avail_w / tex_sz.x.max(1.0)).min(avail_h / tex_sz.y.max(1.0)).min(1.0);

                egui::Area::new(egui::Id::new("image_lightbox"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(screen.min)
                    .interactable(true)
                    .show(ctx, |ui| {
                        ui.expand_to_include_rect(screen);
                        ui.painter().rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(6, 7, 10, 230));
                        ui.painter().rect_filled(top_rect, 0.0, Color32::from_rgba_unmultiplied(p.panel.r(), p.panel.g(), p.panel.b(), 246));
                        ui.painter().line_segment(
                            [egui::pos2(top_rect.left(), top_rect.bottom()), egui::pos2(top_rect.right(), top_rect.bottom())],
                            Stroke::new(1.0_f32, p.line),
                        );
                        ui.painter().rect_filled(bottom_rect, 0.0, Color32::from_rgba_unmultiplied(p.panel.r(), p.panel.g(), p.panel.b(), 242));
                        ui.painter().line_segment(
                            [egui::pos2(bottom_rect.left(), bottom_rect.top()), egui::pos2(bottom_rect.right(), bottom_rect.top())],
                            Stroke::new(1.0_f32, p.line),
                        );

                        // Absorb stray clicks in top & bottom chrome so nothing behind the modal receives events.
                        let _ = ui.interact(top_rect, ui.id().with("lightbox_top_bg"), egui::Sense::click());
                        let _ = ui.interact(bottom_rect, ui.id().with("lightbox_bottom_bg"), egui::Sense::click());
                        let canvas_resp = ui.interact(canvas_rect, ui.id().with("lightbox_canvas"), egui::Sense::click_and_drag());

                        if let Some(lb) = &mut self.lightbox {
                            let (pinch_delta, scroll_y, hover_pos) = ctx.input(|i| {
                                let sy = if i.smooth_scroll_delta.y.abs() > 1e-4 {
                                    i.smooth_scroll_delta.y
                                } else {
                                    i.raw_scroll_delta.y
                                };
                                (i.zoom_delta(), sy, i.pointer.hover_pos())
                            });
                            let pointer_in_canvas = hover_pos.map(|pos| canvas_rect.contains(pos)).unwrap_or(false);
                            if pointer_in_canvas {
                                let cursor_rel = hover_pos.map(|pos| pos - canvas_rect.center());
                                lb.apply_input_zoom(pinch_delta, scroll_y, cursor_rel);
                            } else if (pinch_delta - 1.0).abs() > 1e-4 {
                                lb.apply_input_zoom(pinch_delta, 0.0, None);
                            }

                            if !ctx.wants_keyboard_input() {
                                if ctx.input(|i| i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals)) {
                                    lb.zoom_in();
                                } else if ctx.input(|i| i.key_pressed(egui::Key::Minus)) {
                                    lb.zoom_out();
                                } else if ctx.input(|i| i.key_pressed(egui::Key::Num0)) {
                                    lb.reset_fit();
                                }
                            }

                            if canvas_resp.dragged() {
                                lb.pan += canvas_resp.drag_delta();
                                ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
                            } else if pointer_in_canvas {
                                ctx.set_cursor_icon(egui::CursorIcon::Grab);
                            }

                            if canvas_resp.double_clicked() {
                                if (lb.zoom - 1.0).abs() > 0.05 || lb.pan.length_sq() > 4.0 {
                                    lb.reset_fit();
                                } else {
                                    let cursor_rel = hover_pos.map(|pos| pos - canvas_rect.center());
                                    lb.apply_input_zoom(2.0, 0.0, cursor_rel);
                                }
                            }

                            let draw_sz = tex_sz * (fit_scale * lb.zoom);
                            lb.clamp_pan(canvas_rect.size(), draw_sz);
                            let img_rect = egui::Rect::from_center_size(canvas_rect.center() + lb.pan, draw_sz);

                            if canvas_resp.clicked() {
                                if let Some(pos) = canvas_resp.interact_pointer_pos() {
                                    if !img_rect.contains(pos) {
                                        close_lb = true;
                                    }
                                }
                            }

                            // Paint zoomed & panned image clipped strictly inside the canvas region.
                            let img_painter = ui.painter().with_clip_rect(canvas_rect);
                            img_painter.image(
                                tex_id,
                                img_rect,
                                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                Color32::WHITE,
                            );
                            img_painter.rect_stroke(
                                img_rect,
                                CornerRadius::same(4),
                                Stroke::new(1.0_f32, Color32::from_white_alpha(36)),
                                egui::StrokeKind::Outside,
                            );

                            // Top toolbar: metadata, RAM ONLY · ZERO DISK badge, zoom controls, Edit toggle, Close.
                            ui.scope_builder(egui::UiBuilder::new().max_rect(top_rect.shrink2(egui::vec2(14.0, 7.0))), |ui| {
                                ui.horizontal_centered(|ui| {
                                    ui.label(RichText::new(&img_name).strong().color(p.text));
                                    ui.label(
                                        RichText::new(format!("{}x{} · {} KB", px_size[0], px_size[1], img_kb))
                                            .small()
                                            .color(p.text_dim),
                                    );
                                    egui::Frame::NONE
                                        .fill(Color32::from_rgba_unmultiplied(45, 212, 191, 24))
                                        .stroke(Stroke::new(1.0_f32, GOOD))
                                        .corner_radius(CornerRadius::same(10))
                                        .inner_margin(Margin::symmetric(8, 2))
                                        .show(ui, |ui| {
                                            ui.label(RichText::new("RAM ONLY · ZERO DISK").small().strong().color(GOOD));
                                        });

                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        if ui
                                            .add(egui::Button::new("Close (Esc)").fill(p.card_raised).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(7)))
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            close_lb = true;
                                        }

                                        let edit_toggle = egui::Button::new(
                                            RichText::new(if lb.edit_open { "Hide Edit" } else { "Edit" })
                                                .strong()
                                                .color(if lb.edit_open { Color32::WHITE } else { accent }),
                                        )
                                        .fill(if lb.edit_open { accent } else { p.card_raised })
                                        .stroke(Stroke::new(1.0_f32, accent))
                                        .corner_radius(CornerRadius::same(7));
                                        if ui
                                            .add(edit_toggle)
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text("Toggle in-RAM image edit instruction bar")
                                            .clicked()
                                        {
                                            lb.edit_open = !lb.edit_open;
                                            if lb.edit_open {
                                                self.request_lightbox_edit_focus = true;
                                            }
                                            ctx.request_repaint();
                                        }

                                        ui.add_space(6.0);
                                        if ui
                                            .add(egui::Button::new(RichText::new("1:1").small()).fill(p.card_raised).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(7)))
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text("Native 1:1 pixel size")
                                            .clicked()
                                        {
                                            lb.set_actual_size(fit_scale);
                                        }
                                        if ui
                                            .add(egui::Button::new(RichText::new("Fit").small()).fill(p.card_raised).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(7)))
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text("Fit image to window and reset pan (0)")
                                            .clicked()
                                        {
                                            lb.reset_fit();
                                        }
                                        if ui
                                            .add(egui::Button::new(RichText::new("+").strong()).fill(p.card_raised).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(7)))
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text("Zoom in (+)")
                                            .clicked()
                                        {
                                            lb.zoom_in();
                                        }
                                        let actual_pct = (lb.zoom * fit_scale * 100.0).round().max(1.0) as u32;
                                        ui.label(
                                            RichText::new(format!("{}%", lb.zoom_percent()))
                                                .strong()
                                                .monospace()
                                                .color(p.text),
                                        )
                                        .on_hover_text(format!("View zoom: {}% · Actual pixel scale: {actual_pct}%", lb.zoom_percent()));
                                        if ui
                                            .add(egui::Button::new(RichText::new("-").strong()).fill(p.card_raised).stroke(Stroke::new(1.0_f32, p.line)).corner_radius(CornerRadius::same(7)))
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text("Zoom out (-)")
                                            .clicked()
                                        {
                                            lb.zoom_out();
                                        }
                                    });
                                });
                            });

                            // Bottom bar: zoom hint or interactive in-RAM Edit drawer.
                            ui.scope_builder(egui::UiBuilder::new().max_rect(bottom_rect.shrink2(egui::vec2(16.0, 8.0))), |ui| {
                                if bottom_is_edit_drawer {
                                    let drawer_w = ui.available_width().min(760.0);
                                    let pad = ((ui.available_width() - drawer_w) * 0.5).max(0.0);
                                    ui.horizontal(|ui| {
                                        ui.add_space(pad);
                                        ui.vertical(|ui| {
                                            ui.set_width(drawer_w);
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new("In-RAM Image Edit").strong().small().color(p.text));
                                                if has_image_server {
                                                    ui.label(
                                                        RichText::new("· /v1/images/edits with vision-guided fallback · Zero disk writes")
                                                            .small()
                                                            .color(GOOD),
                                                    );
                                                } else {
                                                    ui.label(
                                                        RichText::new("· Set an Image Server in Settings -> Models & Server -> Advanced")
                                                            .small()
                                                            .color(Color32::from_rgb(245, 178, 72)),
                                                    );
                                                }
                                            });
                                            ui.add_space(5.0);
                                            ui.horizontal(|ui| {
                                                let btn_w = 118.0_f32;
                                                let edit_w = (drawer_w - btn_w - 10.0).max(160.0);
                                                let edit_resp = ui.add_sized(
                                                    [edit_w, 30.0],
                                                    egui::TextEdit::singleline(&mut lb.edit_prompt)
                                                        .hint_text("more glow, darker background, cinematic rim light..."),
                                                );
                                                if self.request_lightbox_edit_focus {
                                                    edit_resp.request_focus();
                                                    self.request_lightbox_edit_focus = false;
                                                }
                                                if edit_resp.changed() {
                                                    self.last_activity = Instant::now();
                                                }
                                                let can_submit = !is_editing && !lb.edit_prompt.trim().is_empty();
                                                if edit_resp.has_focus()
                                                    && can_submit
                                                    && ctx.input(|i| i.key_pressed(egui::Key::Enter))
                                                {
                                                    trigger_edit = true;
                                                }
                                                let submit_lbl = if is_editing { "Editing..." } else { "Edit in RAM" };
                                                let submit_btn = egui::Button::new(
                                                    RichText::new(submit_lbl).strong().color(Color32::WHITE),
                                                )
                                                .fill(if can_submit { accent } else { p.btn })
                                                .corner_radius(CornerRadius::same(7));
                                                if ui
                                                    .add_enabled(can_submit, submit_btn)
                                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                    .on_hover_text("Send image + edit prompt strictly from ZeroOnFree RAM (zero disk temp files)")
                                                    .clicked()
                                                {
                                                    trigger_edit = true;
                                                }
                                            });
                                            ui.add_space(3.0);
                                            ui.label(
                                                RichText::new("Result appends to chat in RAM. SHRED wipes edit prompt, images, and drops in-flight edits.")
                                                    .small()
                                                    .color(p.text_dim),
                                            );
                                        });
                                    });
                                } else {
                                    ui.centered_and_justified(|ui| {
                                        ui.label(
                                            RichText::new("Pinch or scroll to zoom · Drag to pan · Double-click for 2x / Fit · Click Edit in RAM to modify · Esc to close")
                                                .small()
                                                .color(p.text_dim),
                                        );
                                    });
                                }
                            });
                        }
                    });

                if trigger_edit {
                    self.start_image_edit_in_ram();
                }
                if close_lb {
                    self.close_lightbox();
                }
            } else {
                self.close_lightbox();
            }
        }

        if self.streaming || self.compacting || self.switching_model || self.dictating || self.shred_drill_running || self.editing_image {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }
}

#[cfg(windows)]
fn cli_println(msg: &str) {
    use std::io::Write;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h != 0 && h != -1 {
            println!("{msg}");
            return;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            if let Ok(mut con) = std::fs::OpenOptions::new().write(true).open("CONOUT$") {
                let _ = writeln!(con, "{msg}");
                return;
            }
        }
    }
    println!("{msg}");
}

#[cfg(not(windows))]
fn cli_println(msg: &str) {
    println!("{msg}");
}

fn main() -> eframe::Result<()> {
    if std::env::args().any(|a| a == "--drill-shred") {
        let rep = verify::run_live_shred_drill();
        cli_println(&serde_json::to_string_pretty(&rep).unwrap());
        if !rep.ok {
            std::process::exit(1);
        }
        return Ok(());
    }
    if std::env::args().any(|a| a == "--self-test") {
        let (env_url, key) = startup_config();
        let detected = if let Some(ep) = env_url {
            client::fetch_models(&ep, &key).ok().map(|m| (ep, m))
        } else {
            client::auto_detect_endpoint()
        };
        let out = serde_json::json!({
            "ok": true,
            "app": "passage-burner",
            "version": env!("CARGO_PKG_VERSION"),
            "zero_on_free_allocator": true,
            "vision_enabled": true,
            "jailed_tools_enabled": true,
            "detected_endpoint": detected.as_ref().map(|(e, _)| e.as_str()),
            "detected_models": detected.as_ref().map(|(_, m)| m.len()).unwrap_or(0),
            "first_model": detected.as_ref().and_then(|(_, m)| m.first().cloned()),
        });
        cli_println(&serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }

    // Native Rust ZeroOnFree + WDA_EXCLUDEFROMCAPTURE GPU window is ALWAYS used for Burner (LINE-NATIVE-RUST-UI1).
    // Never spawn Edge/Chromium for Burner: browsers write %TEMP% profile caches and lack ZeroOnFree + capture guard.

    let options = eframe::NativeOptions {
        persist_window: false,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1160.0, 760.0])
            .with_min_inner_size([680.0, 460.0])
            .with_icon(icon::app_icon())
            .with_title(format!("Passage Burner v{}", env!("CARGO_PKG_VERSION"))),
        ..Default::default()
    };
    eframe::run_native(
        "Passage Burner",
        options,
        Box::new(|cc| Ok(Box::new(BurnerApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shred_gen_drops_stale_dictation_results() {
        let launch_shred_gen = 1;
        assert!(dictation_event_is_current(launch_shred_gen, 1));
        // After SHRED increments shred_gen to 2, in-flight dictation must be dropped.
        assert!(!dictation_event_is_current(launch_shred_gen, 2));
    }

    #[test]
    fn compaction_guard_drops_stale_results_on_new_message_or_shred() {
        assert!(compaction_event_is_current(1, 1, 1, 1, 5, 5));
        // User sends a new message while compaction is in flight (chat_gen bumps 5 -> 6):
        assert!(!compaction_event_is_current(1, 1, 1, 1, 5, 6));
        // User hits SHRED while compaction is in flight (shred_gen bumps 1 -> 2):
        assert!(!compaction_event_is_current(1, 1, 1, 2, 5, 5));
        // Stream stopped / epoch bumped:
        assert!(!compaction_event_is_current(1, 2, 1, 1, 5, 5));
    }

    #[cfg(windows)]
    #[test]
    fn tts_script_uses_stdin_never_cli_base64() {
        assert!(TTS_STDIN_SCRIPT.contains("[Console]::In.ReadToEnd()"));
        assert!(!TTS_STDIN_SCRIPT.contains("FromBase64String"));
    }

    #[test]
    fn lightbox_zoom_clamping_pinch_wheel_math_and_fit_pan_reset() {
        let mut lb = LightboxState::open(9, false);
        assert_eq!(lb.image_id, 9);
        assert_eq!(lb.zoom, 1.0);
        assert_eq!(lb.pan, egui::Vec2::ZERO);

        // Hard clamp to 0.25..=8.0 (including extreme factors and non-finite inputs).
        lb.apply_zoom_factor(100.0);
        assert_eq!(lb.zoom, LIGHTBOX_MAX_ZOOM);
        assert_eq!(lb.zoom_percent(), 800);
        lb.apply_zoom_factor(0.001);
        assert_eq!(lb.zoom, LIGHTBOX_MIN_ZOOM);
        assert_eq!(lb.zoom_percent(), 25);
        assert_eq!(LightboxState::clamp_zoom(f32::NAN), 1.0);
        assert_eq!(LightboxState::clamp_zoom(f32::INFINITY), 1.0);

        // Pinch / Ctrl+scroll zoom delta takes precedence over scroll_y (no double zoom).
        lb.reset_fit();
        lb.apply_input_zoom(1.75, 300.0, None);
        assert!((lb.zoom - 1.75).abs() < 1e-5);
        assert_eq!(lb.zoom_percent(), 175);

        // Plain mouse-wheel zoom delta math (+300 => 2x, -300 => back to 1x) with cursor-anchored pan.
        lb.reset_fit();
        let cursor = egui::vec2(100.0, -50.0);
        lb.apply_input_zoom(1.0, 300.0, Some(cursor));
        assert!((lb.zoom - 2.0).abs() < 1e-4);
        assert!((lb.pan.x - (-100.0)).abs() < 1e-3);
        assert!((lb.pan.y - 50.0).abs() < 1e-3);
        lb.apply_input_zoom(1.0, -300.0, Some(cursor));
        assert!((lb.zoom - 1.0).abs() < 1e-4);
        assert!(lb.pan.length() < 1e-3);

        // Pan offset resets cleanly on Fit and on 1:1.
        lb.zoom_in();
        lb.pan = egui::vec2(142.0, -88.0);
        lb.reset_fit();
        assert_eq!(lb.zoom, 1.0);
        assert_eq!(lb.pan, egui::Vec2::ZERO);

        lb.pan = egui::vec2(55.0, 33.0);
        lb.set_actual_size(0.5);
        assert!((lb.zoom - 2.0).abs() < 1e-5);
        assert_eq!(lb.pan, egui::Vec2::ZERO);
        lb.set_actual_size(0.05); // 20x would exceed 8.0 -> clamped
        assert_eq!(lb.zoom, LIGHTBOX_MAX_ZOOM);
    }

    #[test]
    fn shred_clears_and_zeroes_lightbox_state_in_place() {
        let mut lb = LightboxState::open(77, true);
        lb.zoom = 2.75;
        lb.pan = egui::vec2(48.0, -24.0);
        lb.edit_prompt = String::with_capacity(96);
        lb.edit_prompt.push_str("more glow, darker background, confidential badge");
        let before_ptr = lb.edit_prompt.as_ptr() as usize;
        let cap = lb.edit_prompt.capacity();

        lb.shred();
        assert_eq!(lb.image_id, 0);
        assert_eq!(lb.zoom, 1.0);
        assert_eq!(lb.pan, egui::Vec2::ZERO);
        assert!(!lb.edit_open);
        assert!(lb.edit_prompt.is_empty());
        assert_eq!(lb.edit_prompt.as_ptr() as usize, before_ptr);
        assert_eq!(lb.edit_prompt.capacity(), cap);
        let raw = unsafe { std::slice::from_raw_parts(lb.edit_prompt.as_ptr(), cap) };
        assert!(raw.iter().all(|&b| b == 0), "edit_prompt buffer must be zeroed in place on Shred");

        let mut slot = Some(LightboxState::open(88, true));
        slot.as_mut().unwrap().edit_prompt.push_str("wipe me");
        shred_lightbox_slot(&mut slot);
        assert!(slot.is_none());
    }

    #[test]
    fn shred_gen_drops_and_zeroes_stale_image_edit_responses() {
        assert!(image_edit_event_is_current(3, 3, 5, 5));
        // SHRED increments shred_gen (5 -> 6): stale image-edit result must be rejected.
        assert!(!image_edit_event_is_current(3, 3, 5, 6));
        // Stop/SHRED increments epoch (3 -> 4): stale image-edit result must be rejected.
        assert!(!image_edit_event_is_current(3, 4, 5, 5));

        let mut source_name = String::with_capacity(32);
        source_name.push_str("secret-cam.png");
        let mut edit_prompt = String::with_capacity(64);
        edit_prompt.push_str("darker background and sharper neon");
        let mut strategy = String::with_capacity(32);
        strategy.push_str("images/edits");
        let mut mime = String::with_capacity(16);
        mime.push_str("image/png");
        let mut b64 = String::with_capacity(64);
        b64.push_str("iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB");
        let b64_ptr = b64.as_ptr();
        let b64_cap = b64.capacity();
        let prompt_ptr = edit_prompt.as_ptr();
        let prompt_cap = edit_prompt.capacity();

        let mut res = Ok((mime, b64, 4096));
        drop_stale_image_edit(&mut source_name, &mut edit_prompt, &mut strategy, &mut res);

        assert!(source_name.is_empty());
        assert!(edit_prompt.is_empty());
        assert!(strategy.is_empty());
        let (ref mime_after, ref b64_after, bytes_after) = res.as_ref().unwrap();
        assert!(mime_after.is_empty());
        assert!(b64_after.is_empty());
        assert_eq!(*bytes_after, 0);
        let raw_b64 = unsafe { std::slice::from_raw_parts(b64_ptr, b64_cap) };
        let raw_prompt = unsafe { std::slice::from_raw_parts(prompt_ptr, prompt_cap) };
        assert!(raw_b64.iter().all(|&b| b == 0), "stale edited image b64 must be zeroed in place");
        assert!(raw_prompt.iter().all(|&b| b == 0), "stale edit prompt must be zeroed in place");
    }
}
