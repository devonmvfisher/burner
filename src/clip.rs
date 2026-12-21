// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! The clipboard for a burner chat (v0.5.3, burner parity). Up to v0.5.2 a burner chat's text could not be copied at
//! all ("other programs can read it, and Windows can keep clipboard history on disk"). Now it can, with that leak
//! closed:
//!
//! 1. `copy_private` puts the text on the Windows clipboard with the three marks Windows reads before it keeps a
//!    clipboard item: `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0 and
//!    `CanUploadToCloudClipboard` = 0. Windows then leaves it out of the clipboard history (Win+V) and out of the
//!    cloud clipboard. Password managers mark what they copy the same way. The text is handed to Windows in a block
//!    of this program's own, and that block is overwritten with zeros the moment Windows has taken the text, so no
//!    copy of it stays in this process (Windows calls go straight to user32 and kernel32, as the capture guard's do;
//!    no crate).
//! 2. `route_copies` runs at the end of every frame (`install` registers it after egui's own text selection): while
//!    the window shows a burner chat or a burner shot (`set_private_mode`), every copy egui asks for (Ctrl+C on
//!    selected text, Ctrl+C or Ctrl+X in a typing box) is taken off egui's list and made with `copy_private`
//!    instead, so no text of a burner reaches the clipboard unmarked.
//! 3. `clear_if_ours` (Shred, and closing the window) empties the clipboard when it still holds what this window put
//!    there. "Still ours" is told by Windows' own count of clipboard changes (`GetClipboardSequenceNumber`), never by
//!    reading the text back: a read makes Windows hand this process a new copy of the text, which it later frees
//!    WITHOUT wiping it, in memory the zero-on-free allocator (`secure.rs`) never sees. The first live drill found
//!    exactly that (seed 8601: one UTF-16 copy of the marker left in this app's memory after Shred, made by Shred's
//!    own read), and two experiments of the job pinned it down (`tools/clip_block_experiment.py`, seed 8690, and
//!    `clip_block_experiment2.py`, seeds 8691 and 8692: a block wiped at hand-over leaves 0 copies in the process
//!    and the text still pastes elsewhere; the process reading its own copy back makes 1 that stays after the
//!    clipboard is emptied).
//!
//! What this cannot reach: a program that reads the clipboard while the text is on it (that is what copying is for),
//! wherever the text was pasted, a clipboard tool that ignores Windows' marks, and, in this process, the copy Windows
//! makes when text is pasted INTO this window from the clipboard (Ctrl+V in the typing box; so it was before
//! v0.5.3): Windows keeps it in memory of its own until that memory is used again.
//!
//! A test build never touches the real clipboard: it keeps a made-up one per test thread (`test_clip`).

use eframe::egui;
#[cfg(test)]
use std::collections::hash_map::DefaultHasher;
#[cfg(test)]
use std::hash::{Hash, Hasher};
use zeroize::Zeroize;

/// What `clear_if_ours` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cleared {
    /// This window put nothing on the clipboard privately (or it was dealt with already).
    Nothing,
    /// The clipboard still held the text this window put there: it was emptied.
    Emptied,
    /// The clipboard holds something else now: it was left alone.
    NotOurs,
    /// The clipboard could not be read or emptied (the real clipboard only; a test's made-up one never fails here).
    #[cfg_attr(test, allow(dead_code))]
    Failed(String),
}

/// The fingerprint of a text: its length in bytes and a hash. Never the text. (The made-up clipboard of a test build
/// tells "still ours" by it; the real one by Windows' count of clipboard changes.)
#[cfg(test)]
fn fingerprint(text: &str) -> (usize, u64) {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    (text.len(), h.finish())
}

/// The few Windows calls the real clipboard path makes (no crate, and no `arboard` here: the same plain declarations
/// as the capture guard's in `app.rs`).
#[cfg(all(windows, not(test)))]
mod win {
    #[link(name = "user32")]
    extern "system" {
        pub fn GetClipboardSequenceNumber() -> u32;
        pub fn OpenClipboard(owner: isize) -> i32;
        pub fn CloseClipboard() -> i32;
        pub fn EmptyClipboard() -> i32;
        pub fn SetClipboardData(format: u32, mem: isize) -> isize;
        pub fn RegisterClipboardFormatW(name: *const u16) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        pub fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
        pub fn GlobalFree(mem: isize) -> isize;
        pub fn GlobalLock(mem: isize) -> *mut u8;
        pub fn GlobalUnlock(mem: isize) -> i32;
        pub fn GlobalSize(mem: isize) -> usize;
    }
    /// winuser.h: text as UTF-16, the form every text copy is kept in.
    pub const CF_UNICODETEXT: u32 = 13;
    /// winbase.h: a block the clipboard takes (it must be movable), and one that starts as zeros.
    pub const GMEM_MOVEABLE: u32 = 0x0002;
    pub const GMEM_ZEROINIT: u32 = 0x0040;
    /// The three marks Windows reads before it keeps a clipboard item (Microsoft's documented clipboard formats): each
    /// is put on the clipboard as four zero bytes.
    pub const MARKS: [&str; 3] = ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];
}

#[cfg(not(test))]
mod real {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    pub(super) static PRIVATE_MODE: AtomicBool = AtomicBool::new(false);
    /// Windows' count of clipboard changes right after the last text `copy_private` put there: while the count is
    /// still this, the clipboard holds that text and nothing else.
    pub(super) static OURS: Mutex<Option<u32>> = Mutex::new(None);
    /// The last failure of a copy made by `route_copies` (the window shows it on its status line).
    pub(super) static FAILED: Mutex<Option<String>> = Mutex::new(None);

    pub(super) fn private_mode() -> bool {
        PRIVATE_MODE.load(Ordering::SeqCst)
    }

    #[cfg(windows)]
    fn change_count() -> u32 {
        // SAFETY: a call with no arguments that only reads a number the system keeps.
        unsafe { win::GetClipboardSequenceNumber() }
    }

    #[cfg(not(windows))]
    fn change_count() -> u32 {
        0
    }

    /// Opens the clipboard, trying for a tenth of a second (another program may hold it for a moment).
    #[cfg(windows)]
    unsafe fn open() -> bool {
        for _ in 0..20 {
            if win::OpenClipboard(0) != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    }

    /// Overwrites a block of this program's own with zeros, for its whole size.
    #[cfg(windows)]
    unsafe fn wipe(block: isize) {
        let at = win::GlobalLock(block);
        if !at.is_null() {
            std::ptr::write_bytes(at, 0, win::GlobalSize(block));
            std::hint::black_box(at);
            win::GlobalUnlock(block);
        }
    }

    /// Puts `wide` (UTF-16, ending in a zero) on the clipboard with the three marks, and gives Windows' count of
    /// clipboard changes afterwards. The block the text is handed over in is this program's own, and it is wiped
    /// the moment Windows has taken the text (Windows keeps its own copy: `tools/clip_block_experiment2.py` of the
    /// job, seed 8691: with the block wiped before the clipboard is closed, another program still reads the text,
    /// and 0 copies of it are left in this process; unwiped, 1). Without all three marks nothing is left on the
    /// clipboard.
    #[cfg(windows)]
    unsafe fn put(wide: &[u16]) -> Result<u32, String> {
        let bytes = std::mem::size_of_val(wide);
        let block = win::GlobalAlloc(win::GMEM_MOVEABLE, bytes);
        if block == 0 {
            return Err("Windows gave no memory for the clipboard, so nothing was copied.".to_string());
        }
        let at = win::GlobalLock(block);
        if at.is_null() {
            win::GlobalFree(block);
            return Err("Windows gave no memory for the clipboard, so nothing was copied.".to_string());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), at, bytes);
        win::GlobalUnlock(block);
        if !open() {
            wipe(block);
            win::GlobalFree(block);
            return Err("Another program is using the clipboard right now, so nothing was copied. Copy again in a moment.".to_string());
        }
        win::EmptyClipboard();
        if win::SetClipboardData(win::CF_UNICODETEXT, block) == 0 {
            // Not taken: the block is still this program's to wipe and free.
            wipe(block);
            win::GlobalFree(block);
            win::CloseClipboard();
            return Err("Windows did not take the text onto the clipboard.".to_string());
        }
        // Taken: Windows has its own copy now, and this program's block is wiped at once.
        wipe(block);
        let mut marked = true;
        for name in win::MARKS {
            let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let format = win::RegisterClipboardFormatW(name.as_ptr());
            let mark = if format == 0 { 0 } else { win::GlobalAlloc(win::GMEM_MOVEABLE | win::GMEM_ZEROINIT, 4) };
            if mark == 0 || win::SetClipboardData(format, mark) == 0 {
                if mark != 0 {
                    win::GlobalFree(mark);
                }
                marked = false;
            }
        }
        if !marked {
            win::EmptyClipboard();
            win::CloseClipboard();
            return Err("Windows did not take the marks that keep a copy out of its clipboard history, so nothing was copied.".to_string());
        }
        win::CloseClipboard();
        Ok(win::GetClipboardSequenceNumber())
    }

    #[cfg(windows)]
    pub(super) fn set(text: &str) -> Result<(), String> {
        // A private copy of this window's that is still on the clipboard is emptied first.
        let _ = clear_if_ours();
        let mut wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `put` opens the clipboard before it touches it and closes it on every way out; the block it
        // writes is one it allocated itself, of exactly the size it copies and wipes.
        let count = unsafe { put(&wide) };
        wide.zeroize();
        *OURS.lock().unwrap_or_else(|p| p.into_inner()) = Some(count?);
        Ok(())
    }

    #[cfg(not(windows))]
    pub(super) fn set(_text: &str) -> Result<(), String> {
        Err("A private copy needs Windows' clipboard marks.".to_string())
    }

    /// Empties the clipboard while it still holds this window's private copy. Nothing is read from it: this
    /// program's own block was wiped when the text was handed over, and a read would make Windows hand this process
    /// a new copy that it later frees without wiping (see the head of this file).
    #[cfg(windows)]
    pub(super) fn clear_if_ours() -> Cleared {
        let Some(ours) = OURS.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            return Cleared::Nothing;
        };
        if change_count() != ours {
            return Cleared::NotOurs;
        }
        // SAFETY: the clipboard is opened before it is emptied and closed on every way out; no memory is touched.
        unsafe {
            if !open() {
                // Another program holds the clipboard right now: it is asked again at the next Shred or at close.
                *OURS.lock().unwrap_or_else(|p| p.into_inner()) = Some(ours);
                return Cleared::Failed("another program is using the clipboard right now".to_string());
            }
            // It cannot change while this program holds it open: still this window's copy?
            if win::GetClipboardSequenceNumber() != ours {
                win::CloseClipboard();
                return Cleared::NotOurs;
            }
            let emptied = win::EmptyClipboard() != 0;
            win::CloseClipboard();
            if emptied {
                Cleared::Emptied
            } else {
                Cleared::Failed("Windows did not empty the clipboard".to_string())
            }
        }
    }

    #[cfg(not(windows))]
    pub(super) fn clear_if_ours() -> Cleared {
        let _ = OURS.lock().unwrap_or_else(|p| p.into_inner()).take();
        Cleared::Nothing
    }
}

/// A made-up clipboard for one test thread, so no test reads or changes the real one.
#[cfg(test)]
pub(crate) mod test_clip {
    use std::cell::RefCell;

    #[derive(Default, Clone, Debug, PartialEq)]
    pub(crate) struct Fake {
        /// What the made-up clipboard holds.
        pub text: Option<String>,
        /// The text on it was put there with the no-history marks.
        pub marked_private: bool,
        pub private_sets: usize,
        pub clears: usize,
        pub private_mode: bool,
        pub ours: Option<(usize, u64)>,
        /// Makes the next private copy fail with this sentence.
        pub fail_next: Option<String>,
    }

    thread_local! {
        pub(crate) static FAKE: RefCell<Fake> = RefCell::new(Fake::default());
    }

    /// A look at this thread's made-up clipboard.
    pub(crate) fn get() -> Fake {
        FAKE.with(|f| f.borrow().clone())
    }

    /// Another program copied `text` (an ordinary copy, unmarked).
    pub(crate) fn other_program_copies(text: &str) {
        FAKE.with(|f| {
            let mut f = f.borrow_mut();
            f.text = Some(text.to_string());
            f.marked_private = false;
        });
    }

    pub(crate) fn fail_next(why: &str) {
        FAKE.with(|f| f.borrow_mut().fail_next = Some(why.to_string()));
    }

    pub(crate) fn reset() {
        FAKE.with(|f| *f.borrow_mut() = Fake::default());
    }
}

/// Says whether the window is showing a burner chat or a burner shot now: the shell sets it before each frame is
/// drawn. While it is on, `route_copies` makes every copy a private one.
pub fn set_private_mode(on: bool) {
    #[cfg(not(test))]
    real::PRIVATE_MODE.store(on, std::sync::atomic::Ordering::SeqCst);
    #[cfg(test)]
    test_clip::FAKE.with(|f| f.borrow_mut().private_mode = on);
}

pub fn private_mode() -> bool {
    #[cfg(not(test))]
    return real::private_mode();
    #[cfg(test)]
    return test_clip::FAKE.with(|f| f.borrow().private_mode);
}

/// Puts `text` on the clipboard marked so Windows keeps it out of the clipboard history and the cloud clipboard, and
/// remembers that it did, for `clear_if_ours` (the real clipboard: Windows' count of clipboard changes at that
/// moment; a test's made-up one: the text's fingerprint). The text itself is never kept.
pub fn copy_private(text: &str) -> Result<(), String> {
    #[cfg(not(test))]
    return real::set(text);
    #[cfg(test)]
    return test_clip::FAKE.with(|f| {
        let mut f = f.borrow_mut();
        if let Some(why) = f.fail_next.take() {
            return Err(why);
        }
        f.text = Some(text.to_string());
        f.marked_private = true;
        f.private_sets += 1;
        f.ours = Some(fingerprint(text));
        Ok(())
    });
}

/// Empties the clipboard when it still holds the text this window last put there privately. What another program,
/// or the owner, copied since is left alone.
pub fn clear_if_ours() -> Cleared {
    #[cfg(not(test))]
    return real::clear_if_ours();
    #[cfg(test)]
    return test_clip::FAKE.with(|f| {
        let mut f = f.borrow_mut();
        let Some(ours) = f.ours.take() else {
            return Cleared::Nothing;
        };
        match f.text.as_deref() {
            Some(now) if fingerprint(now) == ours => {
                f.text = None;
                f.marked_private = false;
                f.clears += 1;
                Cleared::Emptied
            }
            _ => Cleared::NotOurs,
        }
    });
}

/// The sentence for the status line after a Shred or a close, when the clipboard was looked at.
pub fn cleared_sentence(c: &Cleared) -> Option<String> {
    match c {
        Cleared::Nothing | Cleared::NotOurs => None,
        Cleared::Emptied => Some("The clipboard still held text copied from the burner chat: it was emptied.".to_string()),
        Cleared::Failed(e) => Some(format!("The clipboard may still hold text copied from the burner chat: {e}")),
    }
}

/// The failure of a copy `route_copies` made since the last call, if one failed (for the status line).
pub fn take_failure() -> Option<String> {
    #[cfg(not(test))]
    return real::FAILED.lock().unwrap_or_else(|p| p.into_inner()).take();
    #[cfg(test)]
    return None;
}

/// Takes every copy egui was asked to make this frame off its list and makes it privately, while the window shows a
/// burner. Out of that mode it does nothing, and egui's own copy goes on as always.
pub fn route_copies(ctx: &egui::Context) {
    if !private_mode() {
        return;
    }
    let mut texts: Vec<String> = ctx.output_mut(|o| {
        let mut out = Vec::new();
        o.commands.retain_mut(|c| match c {
            egui::OutputCommand::CopyText(t) => {
                out.push(std::mem::take(t));
                false
            }
            _ => true,
        });
        // egui's older field for the same thing; its window code still puts it on the clipboard when it is not empty.
        #[allow(deprecated)]
        if !o.copied_text.is_empty() {
            out.push(std::mem::take(&mut o.copied_text));
        }
        out
    });
    for text in texts.iter_mut() {
        if let Err(_why) = copy_private(text) {
            #[cfg(not(test))]
            {
                *real::FAILED.lock().unwrap_or_else(|p| p.into_inner()) = Some(_why);
            }
        }
        text.zeroize();
    }
}

/// Registers `route_copies` at the end of every frame of `ctx`. It is registered after egui's own text selection
/// (which is registered when the context is made), so a Ctrl+C on selected text is already on egui's list when it runs.
pub fn install(ctx: &egui::Context) {
    ctx.on_end_pass("passage-private-copy", std::sync::Arc::new(route_copies));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ctx: &egui::Context, copy: Option<&str>) -> egui::FullOutput {
        let copy = copy.map(str::to_string);
        ctx.run(egui::RawInput::default(), |ctx| {
            if let Some(text) = copy.clone() {
                ctx.copy_text(text);
            }
        })
    }

    fn copy_commands(out: &egui::FullOutput) -> Vec<String> {
        out.platform_output.commands.iter().filter_map(|c| if let egui::OutputCommand::CopyText(t) = c { Some(t.clone()) } else { None }).collect()
    }

    #[test]
    fn in_private_mode_a_copy_leaves_eguis_list_and_goes_to_the_clipboard_marked() {
        test_clip::reset();
        let ctx = egui::Context::default();
        install(&ctx);
        // Out of private mode (a saved chat on screen): egui's own copy goes on, and this module touches nothing.
        let out = frame(&ctx, Some("ordinary words"));
        assert_eq!(copy_commands(&out), vec!["ordinary words".to_string()], "control: egui's copy is left alone");
        assert_eq!(test_clip::get().private_sets, 0);
        // In private mode: the copy is taken off egui's list and made with the marks.
        set_private_mode(true);
        let out = frame(&ctx, Some("burner words"));
        assert!(copy_commands(&out).is_empty(), "egui would have put the text on the clipboard unmarked: {:?}", copy_commands(&out));
        let clip = test_clip::get();
        assert_eq!((clip.text.as_deref(), clip.marked_private, clip.private_sets), (Some("burner words"), true, 1));
        // A frame that copies nothing changes nothing.
        let _ = frame(&ctx, None);
        assert_eq!(test_clip::get().private_sets, 1);
    }

    #[test]
    fn the_clipboard_is_emptied_only_while_it_still_holds_what_this_window_put_there() {
        test_clip::reset();
        assert_eq!(clear_if_ours(), Cleared::Nothing, "nothing was copied privately");
        copy_private("a burner reply").unwrap();
        assert_eq!(clear_if_ours(), Cleared::Emptied);
        assert_eq!((test_clip::get().text, test_clip::get().clears), (None, 1));
        assert_eq!(clear_if_ours(), Cleared::Nothing, "once dealt with, it is not looked at again");
        // The owner copied something else since: it is left alone.
        copy_private("a burner reply").unwrap();
        test_clip::other_program_copies("a phone number from another program");
        assert_eq!(clear_if_ours(), Cleared::NotOurs);
        assert_eq!(test_clip::get().text.as_deref(), Some("a phone number from another program"));
        assert_eq!(test_clip::get().clears, 1);
        // Only a fingerprint is remembered, never the text.
        copy_private("zebra words").unwrap();
        let ours = test_clip::get().ours.expect("a fingerprint");
        assert_eq!(ours.0, "zebra words".len());
        assert_eq!(cleared_sentence(&Cleared::Nothing), None);
        assert!(cleared_sentence(&Cleared::Emptied).is_some_and(|s| s.contains("emptied")));
    }

    #[test]
    fn a_private_copy_that_fails_says_why() {
        test_clip::reset();
        test_clip::fail_next("The clipboard is not available: busy");
        assert_eq!(copy_private("words").unwrap_err(), "The clipboard is not available: busy");
        assert_eq!(test_clip::get().text, None);
    }
}
