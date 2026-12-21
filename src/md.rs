// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Lightweight zero-dependency Markdown renderer for Burner chat bubbles.
//! Renders **bold**, `inline code`, headings, bullets, and fenced code blocks
//! with a 1-click Private Copy button on each code block.

use crate::clip;
use eframe::egui::{self, text::LayoutJob, Color32, CornerRadius, FontId, Margin, RichText, Stroke, TextFormat};

enum Block<'a> {
    Text(Vec<&'a str>),
    Code { lang: &'a str, body: String },
}

fn parse_blocks(src: &str) -> Vec<Block<'_>> {
    let mut blocks = Vec::new();
    let mut text_buf: Vec<&str> = Vec::new();
    let mut in_code = false;
    let mut code_lang = "";
    let mut code_buf = String::new();

    for line in src.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if in_code {
                blocks.push(Block::Code { lang: code_lang, body: std::mem::take(&mut code_buf) });
                in_code = false;
                code_lang = "";
            } else {
                if !text_buf.is_empty() {
                    blocks.push(Block::Text(std::mem::take(&mut text_buf)));
                }
                in_code = true;
                code_lang = rest.trim();
            }
        } else if in_code {
            if !code_buf.is_empty() {
                code_buf.push('\n');
            }
            code_buf.push_str(line);
        } else {
            text_buf.push(line);
        }
    }
    if in_code && !code_buf.is_empty() {
        blocks.push(Block::Code { lang: code_lang, body: code_buf });
    }
    if !text_buf.is_empty() {
        blocks.push(Block::Text(text_buf));
    }
    blocks
}

fn append_inline(job: &mut LayoutJob, line: &str, base_size: f32, text_col: Color32, code_bg: Color32, accent: Color32, force_bold: bool) {
    let normal = TextFormat {
        font_id: FontId::proportional(base_size),
        color: text_col,
        ..Default::default()
    };
    let bold = TextFormat {
        font_id: FontId::proportional(base_size + 0.4),
        color: Color32::WHITE,
        ..Default::default()
    };
    let code_fmt = TextFormat {
        font_id: FontId::monospace((base_size - 0.8).max(10.0)),
        color: accent,
        background: code_bg,
        ..Default::default()
    };

    let mut rest = line;
    let mut is_bold = force_bold;
    let mut is_code = false;

    while !rest.is_empty() {
        if is_code {
            if let Some(end) = rest.find('`') {
                job.append(&rest[..end], 0.0, code_fmt.clone());
                rest = &rest[end + 1..];
                is_code = false;
            } else {
                job.append(rest, 0.0, code_fmt.clone());
                break;
            }
            continue;
        }
        let next_bold = rest.find("**");
        let next_code = rest.find('`');
        match (next_bold, next_code) {
            (Some(b), Some(c)) if b < c => {
                if b > 0 {
                    job.append(&rest[..b], 0.0, if is_bold { bold.clone() } else { normal.clone() });
                }
                is_bold = !is_bold;
                rest = &rest[b + 2..];
            }
            (_, Some(c)) => {
                if c > 0 {
                    job.append(&rest[..c], 0.0, if is_bold { bold.clone() } else { normal.clone() });
                }
                is_code = true;
                rest = &rest[c + 1..];
            }
            (Some(b), None) => {
                if b > 0 {
                    job.append(&rest[..b], 0.0, if is_bold { bold.clone() } else { normal.clone() });
                }
                is_bold = !is_bold;
                rest = &rest[b + 2..];
            }
            (None, None) => {
                job.append(rest, 0.0, if is_bold { bold.clone() } else { normal.clone() });
                break;
            }
        }
    }
}

pub fn render_markdown(
    ui: &mut egui::Ui,
    src: &str,
    base_size: f32,
    text_col: Color32,
    dim_col: Color32,
    code_bg: Color32,
    border_col: Color32,
    accent: Color32,
    status_out: &mut String,
) {
    for block in parse_blocks(src) {
        match block {
            Block::Code { lang, body } => {
                ui.add_space(4.0);
                egui::Frame::NONE
                    .fill(code_bg)
                    .stroke(Stroke::new(1.0_f32, border_col))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let tag = if lang.is_empty() { "code" } else { lang };
                            ui.label(RichText::new(tag).small().color(dim_col));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add(egui::Button::new(RichText::new("Private Copy").small().color(dim_col)).fill(Color32::TRANSPARENT))
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Copy code block privately (excluded from Win+V history)")
                                    .clicked()
                                {
                                    match clip::copy_private(&body) {
                                        Ok(()) => *status_out = "Code block copied privately (excluded from Win+V and Cloud Clipboard).".to_string(),
                                        Err(e) => *status_out = format!("Copy failed: {e}"),
                                    }
                                }
                            });
                        });
                        ui.add_space(3.0);
                        ui.add(
                            egui::Label::new(RichText::new(&body).monospace().size((base_size - 0.8).max(10.5)).color(text_col))
                                .wrap()
                                .selectable(true),
                        );
                    });
                ui.add_space(4.0);
            }
            Block::Text(lines) => {
                let mut job = LayoutJob::default();
                for (i, raw_line) in lines.iter().enumerate() {
                    if i > 0 {
                        job.append("\n", 0.0, TextFormat { font_id: FontId::proportional(base_size), color: text_col, ..Default::default() });
                    }
                    let t = raw_line.trim_start();
                    if let Some(h) = t.strip_prefix("### ").or_else(|| t.strip_prefix("## ")).or_else(|| t.strip_prefix("# ")) {
                        append_inline(&mut job, h, base_size + 1.5, Color32::WHITE, code_bg, accent, true);
                    } else if let Some(item) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
                        job.append("  •  ", 0.0, TextFormat { font_id: FontId::proportional(base_size), color: accent, ..Default::default() });
                        append_inline(&mut job, item, base_size, text_col, code_bg, accent, false);
                    } else {
                        append_inline(&mut job, raw_line, base_size, text_col, code_bg, accent, false);
                    }
                }
                ui.add(egui::Label::new(job).wrap().selectable(true));
            }
        }
    }
}
