// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Burner memory. Two guards, both needed:
//!
//! 1. `ZeroOnFree` wraps the process allocator so every heap block is overwritten
//!    with zeros before it is released. Copies the app never names (a string that
//!    grew and moved, a JSON body, a laid-out line of text) are wiped when dropped.
//! 2. `shred_string` / `shred_bytes` overwrite a live buffer in place, across its
//!    whole capacity, so Shred does not wait for a drop.
//!
//! What this cannot reach: memory Windows already paged to disk, text handed to the
//! OS (clipboard, an attached screen reader), and the local model server process.

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{compiler_fence, Ordering};
use zeroize::Zeroize;

/// Wraps an allocator so that no freed block keeps its old bytes.
pub struct ZeroOnFree<A: GlobalAlloc>(pub A);

#[inline(never)]
unsafe fn wipe(ptr: *mut u8, len: usize) {
    std::ptr::write_bytes(ptr, 0, len);
    // The block is about to be freed; stop the optimiser from dropping the write as dead.
    std::hint::black_box(ptr);
    compiler_fence(Ordering::SeqCst);
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        wipe(ptr, layout.size());
        self.0.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Never let the inner allocator move the block itself: it would leave the old copy behind.
        let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
        let fresh = self.0.alloc(new_layout);
        if !fresh.is_null() {
            std::ptr::copy_nonoverlapping(ptr, fresh, layout.size().min(new_size));
            wipe(ptr, layout.size());
            self.0.dealloc(ptr, layout);
        }
        fresh
    }
}

/// Overwrites the string's whole buffer (not just its length) with zeros and empties it.
pub fn shred_string(s: &mut String) {
    s.zeroize();
}

/// Overwrites the vector's whole buffer with zeros and empties it.
pub fn shred_bytes(v: &mut Vec<u8>) {
    v.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;
    use std::sync::atomic::AtomicUsize;

    /// Inner allocator that inspects each block at the moment it is handed back.
    struct Spy {
        frees: AtomicUsize,
        dirty_frees: AtomicUsize,
    }

    unsafe impl GlobalAlloc for Spy {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            System.alloc(layout)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let bytes = std::slice::from_raw_parts(ptr, layout.size());
            if bytes.iter().any(|&b| b != 0) {
                self.dirty_frees.fetch_add(1, Ordering::SeqCst);
            }
            self.frees.fetch_add(1, Ordering::SeqCst);
            System.dealloc(ptr, layout)
        }
    }

    #[test]
    fn every_block_is_zero_when_it_is_freed_even_after_it_moved() {
        let z = ZeroOnFree(Spy { frees: AtomicUsize::new(0), dirty_frees: AtomicUsize::new(0) });
        unsafe {
            let small = Layout::from_size_align(96, 8).unwrap();
            let p = z.alloc(small);
            std::ptr::write_bytes(p, 0xAB, 96);
            // Growing moves the data: the old block must be zero when freed, the new one must hold the data.
            let grown = z.realloc(p, small, 4096);
            assert!(std::slice::from_raw_parts(grown, 96).iter().all(|&b| b == 0xAB));
            std::ptr::write_bytes(grown, 0xCD, 4096);
            z.dealloc(grown, Layout::from_size_align(4096, 8).unwrap());
        }
        assert_eq!(z.0.frees.load(Ordering::SeqCst), 2);
        assert_eq!(z.0.dirty_frees.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn shred_string_zeroes_the_whole_buffer_in_place() {
        let mut s = String::with_capacity(96);
        s.push_str("zebra-quartz-UNIT-lantern, a private thought");
        let before = s.as_ptr() as usize;
        let cap = s.capacity();
        shred_string(&mut s);
        assert!(s.is_empty());
        assert_eq!(s.capacity(), cap, "the buffer must stay allocated for the check below to mean anything");
        assert_eq!(s.as_ptr() as usize, before, "same buffer, not a new one");
        let raw = unsafe { std::slice::from_raw_parts(s.as_ptr(), cap) };
        assert!(raw.iter().all(|&b| b == 0));
    }

    #[test]
    fn shred_bytes_zeroes_the_whole_buffer_in_place() {
        let mut v = vec![0x5Au8; 300];
        v.reserve(200);
        let cap = v.capacity();
        shred_bytes(&mut v);
        assert!(v.is_empty());
        let raw = unsafe { std::slice::from_raw_parts(v.as_ptr(), cap) };
        assert!(raw.iter().all(|&b| b == 0));
    }
}
