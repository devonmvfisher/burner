// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Local OpenAI-compatible HTTP/SSE client for llama-server, Ollama, and LM Studio.
//! Supports multimodal image_url attachments, enable_thinking, and OpenAI tool_calls.

use crate::secure::{shred_bytes, shred_string};
use base64::Engine as _;
use eframe::egui;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct WakeTx {
    tx: Sender<WorkerEvent>,
    ctx: egui::Context,
}

impl WakeTx {
    pub fn new(tx: Sender<WorkerEvent>, ctx: egui::Context) -> Self {
        Self { tx, ctx }
    }

    pub fn send(&self, ev: WorkerEvent) {
        if self.tx.send(ev).is_ok() {
            self.ctx.request_repaint();
        }
    }
}

pub const DEFAULT_ENDPOINTS: [&str; 3] = [
    "http://127.0.0.1:8080",
    "http://127.0.0.1:11434",
    "http://127.0.0.1:1234",
];

#[derive(Debug, Clone)]
pub struct ImageAttachment {
    pub id: u64,
    pub name: String,
    pub mime: String,
    pub b64: String,
    pub bytes: usize,
}

impl ImageAttachment {
    pub fn shred(&mut self) {
        self.id = 0;
        shred_string(&mut self.name);
        shred_string(&mut self.mime);
        shred_string(&mut self.b64);
        self.bytes = 0;
    }
}

#[derive(Debug, Clone)]
pub struct ToolCallItem {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

impl ToolCallItem {
    pub fn shred(&mut self) {
        shred_string(&mut self.id);
        shred_string(&mut self.name);
        shred_string(&mut self.arguments);
    }
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    pub reasoning: String,
    pub thought_ms: u64,
    pub meta: String,
    pub images: Vec<ImageAttachment>,
    pub tool_call_id: Option<String>,
    pub tool_calls: Vec<ToolCallItem>,
}

impl ChatMessage {
    pub fn text(role: &str, content: String) -> Self {
        Self {
            role: role.to_string(),
            content,
            reasoning: String::new(),
            thought_ms: 0,
            meta: String::new(),
            images: Vec::new(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn shred(&mut self) {
        shred_string(&mut self.role);
        shred_string(&mut self.content);
        shred_string(&mut self.reasoning);
        self.thought_ms = 0;
        shred_string(&mut self.meta);
        for img in &mut self.images {
            img.shred();
        }
        self.images.clear();
        if let Some(id) = &mut self.tool_call_id {
            shred_string(id);
        }
        self.tool_call_id = None;
        for tc in &mut self.tool_calls {
            tc.shred();
        }
        self.tool_calls.clear();
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ModelChoice {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub vision: bool,
}

#[derive(Debug)]
pub enum WorkerEvent {
    ModelsLoaded {
        endpoint: String,
        models: Vec<String>,
        server_ctx: Option<usize>,
        error: Option<String>,
    },
    ModelChoicesLoaded(Vec<ModelChoice>),
    ModelSwitched {
        id: String,
        result: Result<String, String>,
    },
    LiveServersScanned(Vec<(String, String)>),
    Token {
        epoch: u64,
        text: String,
    },
    Reasoning {
        epoch: u64,
        text: String,
        elapsed_ms: u64,
    },
    Finished {
        epoch: u64,
        ok: bool,
        meta: String,
        error: Option<String>,
        tool_calls: Vec<ToolCallItem>,
    },
    SlotErased(Result<String, String>),
    Dictated {
        shred_gen: u64,
        auto_send: bool,
        result: Result<String, String>,
    },
    Compacted {
        epoch: u64,
        shred_gen: u64,
        chat_gen: u64,
        result: Result<String, String>,
    },
    ImageGenerated {
        epoch: u64,
        shred_gen: u64,
        prompt: String,
        result: Result<(String, usize), String>,
    },
    ImageEdited {
        epoch: u64,
        shred_gen: u64,
        source_name: String,
        edit_prompt: String,
        strategy: String,
        result: Result<(String, String, usize), String>,
    },
    EndpointTested {
        kind: String,
        ok: bool,
        detail: String,
    },
    ShredDrillDone(crate::verify::ShredDrillReport),
    ScreenSightCaptured {
        shred_gen: u64,
        result: Result<ImageAttachment, String>,
    },
}

fn fresh_agent() -> ureq::Agent {
    ureq::AgentBuilder::new().max_idle_connections(0).build()
}

fn normalize_origin(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if scheme.is_empty() || authority.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), authority.to_ascii_lowercase()))
}

/// Return `api_key` ONLY when `target_url` targets the exact configured chat endpoint origin.
/// Never leak the chat Bearer key to localhost port-discovery probes or unrelated endpoints.
pub fn key_for_endpoint<'a>(target_url: &str, configured_chat_url: &str, api_key: &'a str) -> &'a str {
    let k = api_key.trim();
    if k.is_empty() {
        return "";
    }
    match (normalize_origin(target_url), normalize_origin(configured_chat_url)) {
        (Some(a), Some(b)) if a == b => k,
        _ => "",
    }
}

fn with_optional_key(req: ureq::Request, api_key: &str) -> ureq::Request {
    let k = api_key.trim();
    if k.is_empty() {
        req
    } else {
        req.set("Authorization", &format!("Bearer {k}"))
    }
}

/// Query llama-server `/props` for its live context window (`n_ctx`), if supported.
pub fn fetch_server_ctx(base_url: &str, api_key: &str) -> Option<usize> {
    let url = format!("{}/props", base_url.trim_end_matches('/'));
    let agent = fresh_agent();
    let resp = with_optional_key(agent.get(&url), api_key)
        .timeout(Duration::from_secs(2))
        .call()
        .ok()?;
    let body: Value = resp.into_json().ok()?;
    body.get("default_generation_settings")
        .and_then(|g| g.get("n_ctx"))
        .and_then(|v| v.as_u64())
        .or_else(|| body.get("n_ctx").and_then(|v| v.as_u64()))
        .map(|n| n as usize)
}

/// Rough token estimate (~4 chars per token + 768 tokens per attached image).
pub fn estimate_history_tokens(system_prompt: &str, history: &[ChatMessage]) -> usize {
    let mut chars = system_prompt.len();
    let mut img_tokens = 0usize;
    for m in history {
        chars += m.content.len() + m.reasoning.len() + 16;
        img_tokens += m.images.len() * 768;
    }
    (chars / 4) + img_tokens
}

/// Build a bounded compaction transcript so compacting an already-overflowed history
/// drops the oldest messages cleanly instead of causing an HTTP 400 context overflow.
pub fn build_compaction_transcript(history: &[ChatMessage], ctx_limit: usize) -> String {
    // Reserve ~1400 tokens for system prompt, compaction output (768), and framing overhead;
    // use a conservative 3 chars/token ratio so code/JSON doesn't overflow the server window.
    let usable_tokens = ctx_limit.saturating_sub(1400).max(512);
    let max_chars = usable_tokens.saturating_mul(3);

    let mut entries: Vec<String> = Vec::new();
    for m in history {
        if m.role == "tool" {
            continue;
        }
        let who = if m.role == "user" { "User" } else { "Assistant" };
        entries.push(format!("{who}: {}\n\n", m.content));
    }

    let total_chars: usize = entries.iter().map(|e| e.chars().count()).sum();
    if total_chars <= max_chars {
        let mut out = String::with_capacity(entries.iter().map(|e| e.len()).sum());
        for mut e in entries {
            out.push_str(&e);
            shred_string(&mut e);
        }
        return out;
    }

    let notice = "[Earlier messages omitted to fit compaction window]\n\n";
    let notice_chars = notice.chars().count();
    let budget = max_chars.saturating_sub(notice_chars);

    let mut kept_rev: Vec<String> = Vec::new();
    let mut used = 0usize;
    for mut entry in entries.into_iter().rev() {
        let c = entry.chars().count();
        if used + c <= budget {
            used += c;
            kept_rev.push(entry);
        } else if kept_rev.is_empty() && budget > 0 {
            // Even the single newest message exceeds budget: keep its tail cleanly on a char boundary.
            let skip = c.saturating_sub(budget);
            let cut: String = entry.chars().skip(skip).collect();
            shred_string(&mut entry);
            kept_rev.push(cut);
            break;
        } else {
            shred_string(&mut entry);
            break;
        }
    }

    let mut out = String::from(notice);
    for mut e in kept_rev.into_iter().rev() {
        out.push_str(&e);
        shred_string(&mut e);
    }
    out
}

/// Ask the local model to compact the conversation into a concise RAM-only summary.
#[allow(clippy::too_many_arguments)]
pub fn compact_history(
    base_url: String,
    api_key: String,
    model: String,
    mut history: Vec<ChatMessage>,
    ctx_limit: usize,
    epoch: u64,
    live_epoch: Arc<AtomicU64>,
    shred_gen: u64,
    live_shred_gen: Arc<AtomicU64>,
    chat_gen: u64,
    live_chat_gen: Arc<AtomicU64>,
    tx: WakeTx,
) {
    let mut transcript = build_compaction_transcript(&history, ctx_limit);
    for m in &mut history {
        m.shred();
    }
    drop(history);

    let still_current = || {
        live_epoch.load(Ordering::SeqCst) == epoch
            && live_shred_gen.load(Ordering::SeqCst) == shred_gen
            && live_chat_gen.load(Ordering::SeqCst) == chat_gen
    };

    if !still_current() {
        shred_string(&mut transcript);
        return;
    }

    let model_name = if model.trim().is_empty() { "local" } else { model.trim() };
    let payload = json!({
        "model": model_name,
        "stream": false,
        "temperature": 0.2,
        "max_tokens": 768,
        "chat_template_kwargs": { "enable_thinking": false },
        "messages": [
            {
                "role": "system",
                "content": "Compress the conversation below into a tight, factual memory brief (under 250 words). Preserve all key facts, decisions, numbers, file names, and open tasks so the conversation can continue seamlessly."
            },
            {
                "role": "user",
                "content": transcript
            }
        ]
    });
    shred_string(&mut transcript);

    let url = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
    let agent = fresh_agent();
    let mut res = with_optional_key(agent.post(&url), &api_key)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(90))
        .send_json(payload)
        .map_err(|e| format!("Compaction request failed: {e}"))
        .and_then(|r| r.into_json::<Value>().map_err(|e| format!("Invalid JSON during compaction: {e}")))
        .and_then(|v| {
            v.get("choices")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c0| c0.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(|s| s.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Model returned an empty compaction summary.".to_string())
        });

    if still_current() {
        tx.send(WorkerEvent::Compacted { epoch, shred_gen, chat_gen, result: res });
    } else if let Ok(ref mut summary) = res {
        shred_string(summary);
    }
}

/// Probe an optional local Whisper or Image server URL so users get real feedback.
pub fn probe_optional_endpoint(url: &str, api_key: &str) -> (bool, String) {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return (false, "Enter a local URL first.".to_string());
    }
    let agent = fresh_agent();
    for path in ["/health", "/v1/models", ""] {
        let target = format!("{trimmed}{path}");
        match with_optional_key(agent.get(&target), api_key).timeout(Duration::from_secs(3)).call() {
            Ok(r) => return (true, format!("Reachable (HTTP {})", r.status())),
            Err(ureq::Error::Status(code, _)) if code < 500 => {
                return (true, format!("Reachable (HTTP {code})"));
            }
            Err(_) => continue,
        }
    }
    (false, format!("Could not connect to {trimmed}"))
}

const MAX_IMAGE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

fn sniff_image_mime_bytes(bytes: &[u8]) -> Option<&'static str> {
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

/// Resolve an OpenAI-compatible `/v1/images/generations` URL from a base or sibling image endpoint.
pub fn image_generations_url(image_server_url: &str) -> String {
    let base = image_server_url.trim().trim_end_matches('/');
    if base.ends_with("/generations") {
        base.to_string()
    } else if let Some(prefix) = base.strip_suffix("/edits") {
        format!("{prefix}/generations")
    } else if base.ends_with("/v1/images") {
        format!("{base}/generations")
    } else if base.ends_with("/v1") {
        format!("{base}/images/generations")
    } else {
        format!("{base}/v1/images/generations")
    }
}

/// Resolve an OpenAI-compatible `/v1/images/edits` URL from a base or sibling image endpoint.
pub fn image_edits_url(image_server_url: &str) -> String {
    let base = image_server_url.trim().trim_end_matches('/');
    if base.ends_with("/edits") {
        base.to_string()
    } else if let Some(prefix) = base.strip_suffix("/generations") {
        format!("{prefix}/edits")
    } else if base.ends_with("/v1/images") {
        format!("{base}/edits")
    } else if base.ends_with("/v1") {
        format!("{base}/images/edits")
    } else {
        format!("{base}/v1/images/edits")
    }
}

/// Build an OpenAI-compatible `multipart/form-data` body for `/v1/images/edits` strictly in RAM.
pub fn build_image_edit_multipart(
    boundary: &str,
    img_bytes: &[u8],
    filename: &str,
    mime: &str,
    prompt: &str,
) -> Vec<u8> {
    let safe_name: String = filename
        .chars()
        .filter(|c| *c != '"' && *c != '\r' && *c != '\n' && *c != '\\' && *c != '/')
        .collect();
    let safe_name = if safe_name.is_empty() { "ram-edit.png" } else { safe_name.as_str() };
    let mut body: Vec<u8> = Vec::with_capacity(img_bytes.len() + prompt.len() + 512);
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"prompt\"\r\n\r\n{prompt}\r\n").as_bytes(),
    );
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n1\r\n").as_bytes(),
    );
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"size\"\r\n\r\n1024x1024\r\n").as_bytes(),
    );
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"response_format\"\r\n\r\nb64_json\r\n").as_bytes(),
    );
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"{safe_name}\"\r\nContent-Type: {mime}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(img_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

/// Extract and validate an in-RAM base64 image from an OpenAI (`data[0].b64_json` / data URL) or
/// local WebUI (`images[0]`) JSON response, sniffing magic bytes and zeroing the scratch buffer.
pub fn extract_b64_image_from_json(v: &Value) -> Result<(String, String, usize), String> {
    let raw_str = v
        .get("data")
        .and_then(|d| d.as_array())
        .and_then(|a| a.first())
        .and_then(|item| {
            item.get("b64_json")
                .and_then(|s| s.as_str())
                .or_else(|| {
                    item.get("url")
                        .and_then(|s| s.as_str())
                        .filter(|u| u.starts_with("data:image/"))
                })
        })
        .or_else(|| {
            v.get("images")
                .and_then(|a| a.as_array())
                .and_then(|a| a.first())
                .and_then(|s| s.as_str())
        })
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Image server did not return b64_json.".to_string())?;

    let cleaned = if let Some((_, after)) = raw_str.strip_prefix("data:image/").and_then(|rest| rest.split_once("base64,")) {
        after.trim()
    } else {
        raw_str
    };
    let mut b64 = cleaned.to_string();
    let mut decoded = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|_| {
            shred_string(&mut b64);
            "Image server returned invalid base64 image bytes.".to_string()
        })?;
    let byte_len = decoded.len();
    if byte_len == 0 || byte_len > MAX_IMAGE_RESPONSE_BYTES {
        shred_bytes(&mut decoded);
        shred_string(&mut b64);
        return Err("Image response was empty or exceeded 8 MB RAM limit.".to_string());
    }
    let Some(mime) = sniff_image_mime_bytes(&decoded) else {
        shred_bytes(&mut decoded);
        shred_string(&mut b64);
        return Err("Image response was not a valid PNG, JPEG, GIF, or BMP.".to_string());
    };
    shred_bytes(&mut decoded);
    Ok((mime.to_string(), b64, byte_len))
}

fn prepare_edit_image_bytes(source_b64: &str, source_mime: &str) -> Result<(Vec<u8>, &'static str, &'static str), String> {
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(source_b64)
        .map_err(|e| format!("Could not decode source image in RAM: {e}"))?;
    if raw.is_empty() || raw.len() > MAX_IMAGE_RESPONSE_BYTES {
        shred_bytes(&mut raw);
        return Err("Source image is empty or exceeds 8 MB RAM limit.".to_string());
    }
    if source_mime == "image/png" || sniff_image_mime_bytes(&raw) == Some("image/png") {
        return Ok((raw, "image/png", "ram-edit.png"));
    }
    if source_mime == "image/jpeg" || sniff_image_mime_bytes(&raw) == Some("image/jpeg") {
        return Ok((raw, "image/jpeg", "ram-edit.jpg"));
    }
    // Re-encode BMP/GIF to PNG strictly in RAM so /v1/images/edits receives standard PNG bytes.
    let decoded = image::load_from_memory(&raw);
    shred_bytes(&mut raw);
    let img = decoded.map_err(|e| format!("Could not decode source image for RAM edit: {e}"))?;
    let mut png_bytes = Vec::new();
    let mut cur = std::io::Cursor::new(&mut png_bytes);
    img.write_to(&mut cur, image::ImageFormat::Png)
        .map_err(|e| format!("Could not encode PNG in RAM: {e}"))?;
    Ok((png_bytes, "image/png", "ram-edit.png"))
}

fn vision_guide_edit_prompt(
    chat_url: &str,
    chat_api_key: &str,
    chat_model: &str,
    source_mime: &str,
    source_b64: &str,
    edit_prompt: &str,
) -> Result<String, String> {
    let base = chat_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("No local chat/vision server configured for fallback.".to_string());
    }
    let url = format!("{base}/v1/chat/completions");
    let scoped_key = key_for_endpoint(&url, chat_url, chat_api_key);
    let model_name = if chat_model.trim().is_empty() { "local" } else { chat_model.trim() };
    let instruction = format!(
        "Look closely at this image and write a single, vivid, self-contained image generation prompt that preserves the exact subject, framing, and key details while applying this edit instruction: {edit_prompt}. Return ONLY the final image generation prompt with no preamble or quotes."
    );
    let payload = json!({
        "model": model_name,
        "stream": false,
        "temperature": 0.3,
        "max_tokens": 320,
        "chat_template_kwargs": { "enable_thinking": false },
        "messages": [
            {
                "role": "user",
                "content": [
                    { "type": "text", "text": instruction },
                    { "type": "image_url", "image_url": { "url": format!("data:{source_mime};base64,{source_b64}") } }
                ]
            }
        ]
    });
    let agent = fresh_agent();
    let resp = with_optional_key(agent.post(&url), scoped_key)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(90))
        .send_json(payload)
        .map_err(|e| format!("Vision chat server unreachable ({e})"))?;
    let v: Value = resp.into_json().map_err(|e| format!("Invalid JSON from vision model: {e}"))?;
    v.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c0| c0.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|s| s.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Vision model returned an empty edit prompt.".to_string())
}

/// Optional addon: generate an image into RAM via an OpenAI-compatible `/v1/images/generations` endpoint.
#[allow(clippy::too_many_arguments)]
pub fn generate_image_ram(
    image_server_url: String,
    api_key: String,
    mut prompt: String,
    epoch: u64,
    live_epoch: Arc<AtomicU64>,
    shred_gen: u64,
    live_shred_gen: Arc<AtomicU64>,
    tx: WakeTx,
) {
    let url = image_generations_url(&image_server_url);
    let payload = json!({
        "prompt": prompt,
        "n": 1,
        "size": "1024x1024",
        "response_format": "b64_json"
    });
    let agent = fresh_agent();
    let mut res = with_optional_key(agent.post(&url), &api_key)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(180))
        .send_json(payload)
        .map_err(|e| format!("Image server unreachable ({e}). Check Settings -> Models & Server -> Advanced."))
        .and_then(|r| r.into_json::<Value>().map_err(|e| format!("Invalid JSON from image server: {e}")))
        .and_then(|v| {
            let (_, b64, bytes) = extract_b64_image_from_json(&v)?;
            Ok((b64, bytes))
        });

    let still_current = live_epoch.load(Ordering::SeqCst) == epoch
        && live_shred_gen.load(Ordering::SeqCst) == shred_gen;
    if still_current {
        tx.send(WorkerEvent::ImageGenerated { epoch, shred_gen, prompt, result: res });
    } else {
        shred_string(&mut prompt);
        if let Ok((ref mut b64, _)) = res {
            shred_string(b64);
        }
    }
}

/// In-RAM Burner image edit loop: tries `/v1/images/edits` (multipart in RAM) first, then falls back
/// to vision-guided prompt synthesis via the active local chat server + `/v1/images/generations`.
/// Strictly preserves `key_for_endpoint` origin scoping and zeroes every scratch/stale buffer on Shred.
#[allow(clippy::too_many_arguments)]
pub fn edit_image_ram(
    image_server_url: String,
    chat_url: String,
    mut chat_api_key: String,
    chat_model: String,
    mut source_name: String,
    mut source_mime: String,
    mut source_b64: String,
    mut edit_prompt: String,
    epoch: u64,
    live_epoch: Arc<AtomicU64>,
    shred_gen: u64,
    live_shred_gen: Arc<AtomicU64>,
    tx: WakeTx,
) {
    let still_current = || {
        live_epoch.load(Ordering::SeqCst) == epoch
            && live_shred_gen.load(Ordering::SeqCst) == shred_gen
    };

    if !still_current() {
        shred_string(&mut chat_api_key);
        shred_string(&mut source_name);
        shred_string(&mut source_mime);
        shred_string(&mut source_b64);
        shred_string(&mut edit_prompt);
        return;
    }

    let edits_url = image_edits_url(&image_server_url);
    let edits_key = key_for_endpoint(&edits_url, &chat_url, &chat_api_key);

    let primary_res = prepare_edit_image_bytes(&source_b64, &source_mime).and_then(|(mut img_bytes, mime, fname)| {
        let boundary = "----PassageBurnerImageEditBoundary7741";
        let mut body = build_image_edit_multipart(boundary, &img_bytes, fname, mime, &edit_prompt);
        shred_bytes(&mut img_bytes);

        let agent = fresh_agent();
        let resp = with_optional_key(agent.post(&edits_url), edits_key)
            .set("Content-Type", &format!("multipart/form-data; boundary={boundary}"))
            .timeout(Duration::from_secs(180))
            .send_bytes(&body);
        shred_bytes(&mut body);

        let r = resp.map_err(|e| format!("HTTP error on {edits_url}: {e}"))?;
        let v: Value = r.into_json().map_err(|e| format!("Invalid JSON from {edits_url}: {e}"))?;
        extract_b64_image_from_json(&v)
    });

    if let Ok((mut mime, mut b64, bytes)) = primary_res {
        shred_string(&mut chat_api_key);
        shred_string(&mut source_mime);
        shred_string(&mut source_b64);
        if still_current() {
            tx.send(WorkerEvent::ImageEdited {
                epoch,
                shred_gen,
                source_name,
                edit_prompt,
                strategy: "images/edits".to_string(),
                result: Ok((mime, b64, bytes)),
            });
        } else {
            shred_string(&mut source_name);
            shred_string(&mut edit_prompt);
            shred_string(&mut mime);
            shred_string(&mut b64);
        }
        return;
    }

    let edits_err = primary_res.err().unwrap_or_else(|| "images/edits failed".to_string());
    if !still_current() {
        shred_string(&mut chat_api_key);
        shred_string(&mut source_name);
        shred_string(&mut source_mime);
        shred_string(&mut source_b64);
        shred_string(&mut edit_prompt);
        return;
    }

    // Fallback: ask the configured local multimodal chat model to write a faithful edited prompt,
    // then render strictly in RAM via `/v1/images/generations`.
    let guided = vision_guide_edit_prompt(&chat_url, &chat_api_key, &chat_model, &source_mime, &source_b64, &edit_prompt);
    shred_string(&mut source_mime);
    shred_string(&mut source_b64);

    if !still_current() {
        if let Ok(mut g) = guided {
            shred_string(&mut g);
        }
        shred_string(&mut chat_api_key);
        shred_string(&mut source_name);
        shred_string(&mut edit_prompt);
        return;
    }

    let mut final_res: Result<(String, String, usize), String> = match guided {
        Ok(mut guided_prompt) => {
            let gen_url = image_generations_url(&image_server_url);
            let gen_key = key_for_endpoint(&gen_url, &chat_url, &chat_api_key);
            let payload = json!({
                "prompt": guided_prompt,
                "n": 1,
                "size": "1024x1024",
                "response_format": "b64_json"
            });
            shred_string(&mut guided_prompt);
            let agent = fresh_agent();
            with_optional_key(agent.post(&gen_url), gen_key)
                .set("Content-Type", "application/json")
                .timeout(Duration::from_secs(180))
                .send_json(payload)
                .map_err(|e| format!("Image edit failed: /images/edits ({edits_err}); vision fallback ({e})"))
                .and_then(|r| {
                    r.into_json::<Value>()
                        .map_err(|e| format!("Invalid JSON from fallback image server: {e}"))
                })
                .and_then(|v| extract_b64_image_from_json(&v))
        }
        Err(vis_err) => Err(format!(
            "Image edit failed: /images/edits ({edits_err}); vision fallback ({vis_err})"
        )),
    };

    shred_string(&mut chat_api_key);
    if still_current() {
        tx.send(WorkerEvent::ImageEdited {
            epoch,
            shred_gen,
            source_name,
            edit_prompt,
            strategy: "vision-guided images/generations".to_string(),
            result: final_res,
        });
    } else {
        shred_string(&mut source_name);
        shred_string(&mut edit_prompt);
        if let Ok((ref mut mime, ref mut b64, _)) = final_res {
            shred_string(mime);
            shred_string(b64);
        }
    }
}

/// Scan candidate local servers and return ONLY the ones that are actually reachable right now.
/// Only sends `api_key` to `startup_url` (never to unrelated localhost discovery ports).
pub fn scan_live_servers(startup_url: &str, api_key: &str) -> Vec<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    let s = startup_url.trim().trim_end_matches('/').to_string();
    if !s.is_empty() {
        candidates.push(("Active server".to_string(), s.clone()));
    }
    for (label, url) in [
        ("llama-server :8080", "http://127.0.0.1:8080"),
        ("Ollama :11434", "http://127.0.0.1:11434"),
        ("LM Studio :1234", "http://127.0.0.1:1234"),
    ] {
        if url != s {
            candidates.push((label.to_string(), url.to_string()));
        }
    }
    let mut live = Vec::new();
    for (label, url) in candidates {
        let scoped_key = key_for_endpoint(&url, &s, api_key);
        if fetch_models(&url, scoped_key).is_ok() {
            live.push((label, url));
        }
    }
    live
}

/// Optional generic model-manager hook (configured via PASSAGE_BURNER_MODELS_HOOK).
#[cfg(windows)]
pub fn run_models_hook(hook_path: &str, action: &str, model_id: Option<&str>) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("powershell");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", hook_path, "-Action", action]);
    if let Some(id) = model_id {
        cmd.args(["-ModelId", id]);
    }
    let out = cmd
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Model hook failed to run: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() { format!("Model hook exited with error: {stdout}") } else { stderr })
    }
}

#[cfg(not(windows))]
pub fn run_models_hook(_hook_path: &str, _action: &str, _model_id: Option<&str>) -> Result<String, String> {
    Err("Model hook is Windows-only in this build.".to_string())
}

/// Probe `/v1/models` on a single endpoint.
pub fn fetch_models(base_url: &str, api_key: &str) -> Result<Vec<String>, String> {
    let url = format!("{}/v1/models", base_url.trim_end_matches('/'));
    let agent = fresh_agent();
    let resp = with_optional_key(agent.get(&url), api_key)
        .timeout(Duration::from_secs(3))
        .call()
        .map_err(|e| format!("could not reach {url}: {e}"))?;
    let body: Value = resp.into_json().map_err(|e| format!("invalid JSON from /v1/models: {e}"))?;
    let mut out = Vec::new();
    if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                let trimmed = id.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.get("model").or_else(|| item.get("name")).and_then(|v| v.as_str()) {
                    let trimmed = id.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Try the standard local ports (8080 llama-server, 11434 Ollama, 1234 LM Studio) in order.
/// Never sends any Bearer auth key during unconfigured localhost port discovery.
pub fn auto_detect_endpoint() -> Option<(String, Vec<String>)> {
    for ep in DEFAULT_ENDPOINTS {
        if let Ok(models) = fetch_models(ep, "") {
            return Some((ep.to_string(), models));
        }
    }
    None
}

/// Build the OpenAI-compatible streaming chat completion request body.
pub fn build_chat_payload(
    model: &str,
    system_prompt: &str,
    history: &[ChatMessage],
    temperature: f32,
    enable_thinking: bool,
    tools: Option<Value>,
    num_ctx: Option<usize>,
) -> Value {
    let mut messages = Vec::with_capacity(history.len() + 1);
    if !system_prompt.trim().is_empty() {
        messages.push(json!({"role": "system", "content": system_prompt.trim()}));
    }
    for m in history {
        if m.role == "tool" {
            if let Some(id) = &m.tool_call_id {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": id,
                    "content": m.content
                }));
            }
            continue;
        }
        if m.role != "user" && m.role != "assistant" {
            continue;
        }
        if m.role == "assistant" && !m.tool_calls.is_empty() {
            let calls: Vec<Value> = m
                .tool_calls
                .iter()
                .map(|c| {
                    json!({
                        "id": c.id,
                        "type": "function",
                        "function": { "name": c.name, "arguments": c.arguments }
                    })
                })
                .collect();
            messages.push(json!({
                "role": "assistant",
                "content": m.content,
                "tool_calls": calls
            }));
        } else if m.images.is_empty() {
            messages.push(json!({"role": m.role, "content": m.content}));
        } else {
            let text = if m.content.trim().is_empty() { "Describe this picture." } else { m.content.as_str() };
            let mut parts = vec![json!({"type": "text", "text": text})];
            for img in &m.images {
                parts.push(json!({
                    "type": "image_url",
                    "image_url": { "url": format!("data:{};base64,{}", img.mime, img.b64) }
                }));
            }
            messages.push(json!({"role": m.role, "content": parts}));
        }
    }
    let model_name = if model.trim().is_empty() { "local" } else { model.trim() };
    let mut body = json!({
        "model": model_name,
        "messages": messages,
        "stream": true,
        "temperature": temperature,
        "max_tokens": 2048,
        "chat_template_kwargs": { "enable_thinking": enable_thinking }
    });
    if let Some(t) = tools {
        body["tools"] = t;
        body["tool_choice"] = json!("auto");
    }
    if let Some(ctx_len) = num_ctx {
        body["options"] = json!({ "num_ctx": ctx_len });
    }
    body
}

/// Stream a chat reply over a non-pooled connection, aborting immediately if `live_epoch != epoch`.
#[allow(clippy::too_many_arguments)]
pub fn stream_chat(
    base_url: String,
    api_key: String,
    model: String,
    system_prompt: String,
    temperature: f32,
    enable_thinking: bool,
    tools: Option<Value>,
    num_ctx: Option<usize>,
    mut history: Vec<ChatMessage>,
    epoch: u64,
    live_epoch: Arc<AtomicU64>,
    tx: WakeTx,
) {
    let t0 = Instant::now();
    let payload = build_chat_payload(&model, &system_prompt, &history, temperature, enable_thinking, tools, num_ctx);
    for m in &mut history {
        m.shred();
    }
    drop(history);

    let url = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
    let agent = fresh_agent();
    let resp = match with_optional_key(agent.post(&url), &api_key)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(300))
        .send_json(payload)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            let body = r.into_string().unwrap_or_default();
            let short: String = body.chars().take(240).collect();
            tx.send(WorkerEvent::Finished {
                epoch,
                ok: false,
                meta: String::new(),
                error: Some(format!("Server returned HTTP {code}: {short}")),
                tool_calls: Vec::new(),
            });
            return;
        }
        Err(e) => {
            tx.send(WorkerEvent::Finished {
                epoch,
                ok: false,
                meta: String::new(),
                error: Some(format!("Could not reach local model server ({e}). Check Server settings.")),
                tool_calls: Vec::new(),
            });
            return;
        }
    };

    let reader = BufReader::new(resp.into_reader());
    let mut chunks = 0usize;
    let mut first_ms: Option<u128> = None;
    let mut reason_start: Option<Instant> = None;
    let mut calls: Vec<ToolCallItem> = Vec::new();

    for line_res in reader.lines() {
        if live_epoch.load(Ordering::SeqCst) != epoch {
            return;
        }
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                tx.send(WorkerEvent::Finished {
                    epoch,
                    ok: false,
                    meta: String::new(),
                    error: Some(format!("Stream interrupted: {e}")),
                    tool_calls: Vec::new(),
                });
                return;
            }
        };
        let trimmed = line.trim();
        if !trimmed.starts_with("data:") {
            continue;
        }
        let data = trimmed.trim_start_matches("data:").trim();
        if data == "[DONE]" {
            break;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(data) else { continue };
        let Some(delta) = chunk.get("choices").and_then(|c| c.as_array()).and_then(|a| a.first()).and_then(|c0| c0.get("delta")) else {
            continue;
        };

        if let Some(rc) = delta.get("reasoning_content").and_then(|v| v.as_str()) {
            if !rc.is_empty() {
                if first_ms.is_none() {
                    first_ms = Some(t0.elapsed().as_millis());
                }
                let rs = *reason_start.get_or_insert_with(Instant::now);
                chunks += 1;
                tx.send(WorkerEvent::Reasoning {
                    epoch,
                    text: rc.to_string(),
                    elapsed_ms: rs.elapsed().as_millis() as u64,
                });
            }
        }

        if let Some(content) = delta.get("content").and_then(|v| v.as_str()) {
            if !content.is_empty() {
                if first_ms.is_none() {
                    first_ms = Some(t0.elapsed().as_millis());
                }
                chunks += 1;
                tx.send(WorkerEvent::Token { epoch, text: content.to_string() });
            }
        }

        if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
            for tc in tcs {
                let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                while calls.len() <= idx {
                    calls.push(ToolCallItem {
                        id: format!("call_{idx}"),
                        name: String::new(),
                        arguments: String::new(),
                    });
                }
                if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                    if !id.is_empty() {
                        calls[idx].id = id.to_string();
                    }
                }
                if let Some(func) = tc.get("function") {
                    if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                        if !name.is_empty() {
                            calls[idx].name.push_str(name);
                        }
                    }
                    if let Some(args) = func.get("arguments").and_then(|v| v.as_str()) {
                        if !args.is_empty() {
                            if first_ms.is_none() {
                                first_ms = Some(t0.elapsed().as_millis());
                            }
                            chunks += 1;
                            calls[idx].arguments.push_str(args);
                        }
                    }
                }
            }
        }
    }

    let valid_calls: Vec<ToolCallItem> = calls.into_iter().filter(|c| !c.name.trim().is_empty()).collect();
    let elapsed = t0.elapsed().as_secs_f64();
    let tps = if elapsed > 0.05 { (chunks as f64) / elapsed } else { 0.0 };
    tx.send(WorkerEvent::Finished {
        epoch,
        ok: true,
        meta: format!("{chunks} chunks · first token {}ms · {tps:.1} tok/s · {elapsed:.1}s", first_ms.unwrap_or(0)),
        error: None,
        tool_calls: valid_calls,
    });
}

/// Ask llama-server to erase KV cache slot 0 (best-effort; Ollama and LM Studio ignore /slots).
pub fn erase_llama_slot(base_url: &str, api_key: &str) -> Result<String, String> {
    let url = format!("{}/slots/0?action=erase", base_url.trim_end_matches('/'));
    let agent = fresh_agent();
    match with_optional_key(agent.post(&url), api_key)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(4))
        .send_json(json!({}))
    {
        Ok(r) => Ok(format!("llama-server slot 0 erased (HTTP {})", r.status())),
        Err(ureq::Error::Status(404, _)) => Ok("server does not expose /slots/0 (restart your local server to flush its KV RAM)".to_string()),
        Err(ureq::Error::Status(code, _)) => Err(format!("slot erase refused (HTTP {code})")),
        Err(e) => Err(format!("could not reach server to erase slot ({e})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_multimodal_payload_with_image_and_tools() {
        let mut msg = ChatMessage::text("user", "read this receipt".to_string());
        msg.images.push(ImageAttachment {
            id: 1,
            name: "receipt.png".into(),
            mime: "image/png".into(),
            b64: "AAAA".into(),
            bytes: 3,
        });
        let v = build_chat_payload("qwen38-9b-heretic", "Be concise.", &[msg], 0.2, false, Some(json!([])), Some(65536));
        assert_eq!(v["model"], "qwen38-9b-heretic");
        assert_eq!(v["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(v["options"]["num_ctx"], 65536);
        assert!(v["tools"].is_array());
        let parts = v["messages"][1]["content"].as_array().unwrap();
        assert_eq!(parts[0]["text"], "read this receipt");
        assert_eq!(parts[1]["image_url"]["url"], "data:image/png;base64,AAAA");
    }

    #[test]
    fn estimates_tokens_for_text_and_images() {
        let mut msg = ChatMessage::text("user", "a".repeat(400));
        msg.images.push(ImageAttachment {
            id: 1,
            name: "s.png".into(),
            mime: "image/png".into(),
            b64: "AAAA".into(),
            bytes: 3,
        });
        let est = estimate_history_tokens("sys", &[msg]);
        assert!(est >= 868 && est <= 900);
    }

    #[test]
    fn key_for_endpoint_only_matches_configured_chat_origin() {
        let secret = "sk-burner-secret-token";
        assert_eq!(
            key_for_endpoint("http://127.0.0.1:8080/v1/models", "http://127.0.0.1:8080", secret),
            secret
        );
        assert_eq!(
            key_for_endpoint("http://127.0.0.1:11434/v1/models", "http://127.0.0.1:8080", secret),
            ""
        );
        assert_eq!(
            key_for_endpoint("http://127.0.0.1:9000/v1/audio/transcriptions", "http://127.0.0.1:8080", secret),
            ""
        );
        assert_eq!(
            key_for_endpoint("http://127.0.0.1:8080", "", secret),
            ""
        );
    }

    #[test]
    fn compaction_transcript_trims_oldest_messages_on_overflow() {
        let mut history = Vec::new();
        for i in 0..20 {
            history.push(ChatMessage::text(
                if i % 2 == 0 { "user" } else { "assistant" },
                format!("msg-{i:02}: {}", "x".repeat(400)),
            ));
        }
        // ctx_limit = 2048 -> usable_tokens = 648 -> max_chars = 1944
        let trimmed = build_compaction_transcript(&history, 2048);
        assert!(trimmed.starts_with("[Earlier messages omitted to fit compaction window]"));
        assert!(trimmed.chars().count() <= 648 * 3, "transcript exceeded compaction window");
        assert!(trimmed.contains("msg-19:"), "newest message must be preserved");
        assert!(!trimmed.contains("msg-00:"), "oldest overflowed message must be dropped");
    }

    #[test]
    fn image_edit_urls_and_key_scoping_preserve_origin_boundary() {
        assert_eq!(image_edits_url("http://127.0.0.1:7860"), "http://127.0.0.1:7860/v1/images/edits");
        assert_eq!(
            image_edits_url("http://127.0.0.1:7860/v1/images/generations"),
            "http://127.0.0.1:7860/v1/images/edits"
        );
        assert_eq!(
            image_generations_url("http://127.0.0.1:7860/v1/images/edits"),
            "http://127.0.0.1:7860/v1/images/generations"
        );
        let secret = "sk-local-chat-only";
        let edits_other = image_edits_url("http://127.0.0.1:7860");
        assert_eq!(key_for_endpoint(&edits_other, "http://127.0.0.1:8080", secret), "");
        let edits_same = image_edits_url("http://127.0.0.1:8080");
        assert_eq!(key_for_endpoint(&edits_same, "http://127.0.0.1:8080", secret), secret);
    }

    #[test]
    fn builds_multipart_image_edit_payload_and_extracts_valid_png_in_ram() {
        let png_sig: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let body = build_image_edit_multipart("BDRY", &png_sig, "bad\"name\r\n.png", "image/png", "more glow");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"prompt\"\r\n\r\nmore glow\r\n"));
        assert!(text.contains("name=\"image\"; filename=\"badname.png\""));
        assert!(text.contains("Content-Type: image/png"));

        let encoded = base64::engine::general_purpose::STANDARD.encode(png_sig);
        let resp = json!({ "data": [{ "b64_json": encoded }] });
        let (mime, b64, bytes) = extract_b64_image_from_json(&resp).unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(bytes, 8);
        assert!(!b64.is_empty());
    }
}
