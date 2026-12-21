# Passage Burner (`v0.13.1`)

A standalone native Windows chat client for local LLMs (`llama-server`, Ollama, LM Studio) built for one job: ask sensitive questions, paste screenshots, or drop private CSV/JSON/text files into a local model, then wipe the conversation from RAM, the clipboard, and the server KV cache when you are done.

It has no account, no cloud backend, no telemetry, and no database. It runs as a single native Rust window and, by default, talks only to the local model endpoint you choose. If you configure a LAN or HTTPS endpoint, prompts and attachments go there.

## What makes it different from a "Temporary Chat" button

Most temporary chat toggles only skip writing a database row while leaving prompts in heap memory, Windows Clipboard History (`Win+V`), Cloud Clipboard, screen capture buffers, and the local model server's KV cache.

Passage Burner enforces six mechanical guards:

1. **Zero-on-free global allocator (`src/secure.rs`):** Every heap allocation (including resized strings, JSON payloads, images, audio buffers, and UI text) is overwritten with zeros before `dealloc` or `realloc` frees the block.
2. **Zero disk writes by default (`persist_window: false`):** Messages, pasted screenshots, thumbnails, Undo snapshots, and settings live strictly in RAM. Nothing is written to AppData, Temp, or SQLite unless you explicitly tick `Keep` on specific messages and use selective save.
3. **Capture-hidden window (toggleable):** Sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on Windows so OBS, screen recorders, and Windows Recall see black instead of your chat. You can switch capture visibility off when you want to take a screenshot.
4. **Private clipboard (`src/clip.rs`):** Copying a reply or code block attaches Microsoft's documented clipboard exclusion marks (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`) and zeroes the hand-over block immediately. Shred empties the clipboard if it still holds text copied from this window.
5. **Real Shred (`Ctrl+Shift+Backspace` or button) plus auto-shred on exit and idle:** Immediately stops any active voice playback, zeroes all messages, images, textures, composer text, attachments, and Undo buffers in place, clears the private clipboard, and sends `/slots/0?action=erase` to `llama-server`.
6. **Compaction plus built-in live RAM proof (`src/verify.rs`):** Shows a live server context meter, supports manual compaction and optional auto-compaction, and includes a Win32 `VirtualQuery` RAM scanner (`--drill-shred`) that plants canary secrets, shreds them, and checks that zero copies remain in committed process RAM.

## Built-in capabilities

- **Zero-config local auto-detect:** Launches straight into any running `llama-server` (`:8080`), Ollama (`:11434`), or LM Studio (`:1234`), reads available models from `/v1/models` and live context size from `/props`, and shows a setup card if no local server is running yet. You can also enter any OpenAI-compatible URL. Keep it on localhost or a trusted LAN for a strictly local setup.
- **Vision and RAM lightbox:** Paste screenshots with `Ctrl+V` or drop PNG/JPG/GIF/BMP files. Images are verified by magic bytes, rendered from RAM-only thumbnails, and wiped on Shred. Screen capture is explicit-click only.
- **Markdown, edit/retry, and code blocks:** Renders headings, bold, inline code, lists, collapsible reasoning traces, and recessed code blocks with one-click private copy.
- **Optional jailed folder tools:** Grants file tools strictly inside one folder you pick, with `Ask` / `Auto` / `Plan` permissions and a RAM-only Undo stack.
- **Voice and dictation:** Local dictation via Windows voice typing or offline SAPI 5, plus optional read-aloud through the local Windows speech synthesizer. Speech text is passed over piped stdin so replies do not appear in process command lines.
- **Optional media/Whisper endpoints:** Optional speech-to-text and image endpoint URLs under `Settings -> Models & Server -> Advanced local endpoints`. They are blank by default. Use a loopback or trusted LAN URL to keep media on your network; an HTTPS URL sends it to that host.
- **Optional environment variables:**
  - `PASSAGE_BURNER_URL`: startup server URL
  - `PASSAGE_BURNER_KEY` / `PASSAGE_BURNER_KEY_FILE`: optional Bearer token or key file path
  - `PASSAGE_BURNER_WHISPER_URL` / `PASSAGE_BURNER_IMAGE_URL`: optional speech/image server URLs
  - `PASSAGE_BURNER_MODELS_HOOK`: optional external model-manager script (`-Action list` / `-Action switch -ModelId <id>`)

## Honest threat model (what this does NOT protect)

- Memory Windows already paged out to `pagefile.sys` before Shred.
- Prompt bytes still resident inside your local model server's process RAM (`llama-server`, Ollama, or LM Studio) until you restart that server process. Calling `/slots/0?action=erase` clears KV slot state, not every heap copy inside the server. For maximum hygiene, restart your local model server after Shred.
- Windows voice typing (`Win+H`) uses Windows speech settings. For fully offline voice, use `Offline SAPI 5` dictation or a local Whisper server.
- Text you paste into another application, or a third-party clipboard manager that ignores Windows clipboard exclusion formats.
- If you point chat, speech, or image settings at a LAN or HTTPS host, prompts, audio, or images leave your PC for that host. Auth keys are only sent to the matching configured chat endpoint, and localhost port discovery sends no key.
- Physical cold-boot attacks or kernel/admin spyware already running on your machine.

## Quickstart

1. Start any local OpenAI-compatible model server on your machine:
   - Ollama (`http://127.0.0.1:11434`)
   - LM Studio (`http://127.0.0.1:1234`)
   - `llama-server` (`http://127.0.0.1:8080`)
2. Build, test, and run from source on Windows with the Rust MSVC toolchain and Visual Studio C++ build tools installed:

```powershell
cargo test
cargo build --release
.\target\release\passage-burner.exe --self-test
.\target\release\passage-burner.exe --drill-shred
.\target\release\passage-burner.exe
```

3. Optional: verify the zero-on-free RAM wipe from outside the process. Python 3.10+ is required for the checker only:

```powershell
# Type a unique marker string in Passage Burner (e.g. ZEBRA-QUARTZ-9914), then run:
python tools\verify_shred.py ZEBRA-QUARTZ-9914
# Click SHRED inside Passage Burner, then run again (expect 0 copies):
python tools\verify_shred.py ZEBRA-QUARTZ-9914
```

## License

Dual-licensed under MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).

## Windows Smart App Control Note

Prebuilt Windows binaries are produced on GitHub-hosted runners with `SHA256SUMS.txt` via `.github/workflows/release.yml`. Until a public code-signing certificate is active (SignPath Foundation application pending or Azure Artifact Signing), Windows 11 Smart App Control in Enforcement mode may block unsigned executables (including locally compiled `cargo test` binaries) with error `4551`. On Windows 11 Pro, you can test inside Windows Sandbox without changing host security settings.
