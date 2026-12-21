PROVENANCE: passage-burner (Standalone Single-PC Native Rust RAM-Only Local LLM Client) | v0.13.1 public snapshot 2026-12-21 | rung TOOL
Need:   Smallest useful standalone single-PC Windows native Rust app for local LLMs (llama-server, Ollama, LM Studio) where a user can drop sensitive CSV/JSON/text files into a local model and verifiably zero all chat memory on Shred.
Ours:   This repository is the self-contained native Rust release: `src/main.rs`, `src/client.rs`, `src/tools.rs`, `src/verify.rs`, `tools/verify_shred.py`, and `README.md`, plus `src/secure.rs`, `src/clip.rs`, and `src/audio.rs` adapted from the author's own MIT/Apache-2.0 code. No machine-specific endpoints, SSH targets, key files, personal paths, cloud fallbacks, or external product dependencies are included.
Absorb:
  - own:        `Cargo.toml`, `src/*.rs`, `tools/verify_shred.py`, `README.md`, `LICENSE-MIT`, `LICENSE-APACHE` | Devon Fisher | MIT OR Apache-2.0
  - dependency: `eframe` / `egui` 0.31 | MIT OR Apache-2.0 | native Rust GPU GUI
  - dependency: `serde` 1.0 / `serde_json` 1.0 | MIT OR Apache-2.0 | JSON serialization
  - dependency: `ureq` 2.12 | MIT OR Apache-2.0 | synchronous HTTP/SSE client with non-pooled connections
  - dependency: `zeroize` 1.9 | MIT OR Apache-2.0 | in-place buffer zeroization
  - dependency: `raw-window-handle` 0.6 | MIT OR Apache-2.0 OR Zlib | Win32 HWND access for `SetWindowDisplayAffinity`
  - dependency: `base64` 0.22 | MIT OR Apache-2.0 | image data URL decoding/encoding
  - dependency: `arboard` 3.7 | MIT OR Apache-2.0 | private clipboard image/text integration
  - dependency: `image` 0.25 | MIT OR Apache-2.0 | PNG/JPEG/GIF/BMP decode and RAM thumbnails
Reject: Electron / WebView2 (`400-800 MB` Chromium overhead); GPL/AGPL dependencies; telemetry; disk chat history; hardcoded private-network plumbing; cloud fallbacks.
Add:    Standalone zero-disk burner chat with drag-and-drop RAM-only attachments, capture hiding, private clipboard exclusion, non-pooled SSE streaming, one-click Shred, and an outside Windows `ReadProcessMemory` verification script.
