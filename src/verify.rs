// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Built-in live process-RAM shred verifier (`--drill-shred` and Settings -> Privacy & Burner).
//! Constructs a unique secret canary from two separate halves so the literal needle never sits
//! in static `.rdata` or on the scanner stack, plants multiple copies across live `String` and
//! `Vec<u8>` heap allocations (including resized/reallocated buffers), scans every committed
//! readable Win32 virtual memory page of this process via `VirtualQuery` BEFORE shred, executes
//! `shred_string` / `shred_bytes` + drop, and re-scans every committed page AFTER shred to prove
//! 0 copies remain in process RAM.

use crate::secure::{shred_bytes, shred_string};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, serde::Serialize)]
pub struct ShredDrillReport {
    pub ok: bool,
    pub pid: u32,
    pub scanned_mb: f64,
    pub regions_scanned: usize,
    pub copies_before: usize,
    pub copies_after: usize,
    pub elapsed_ms: u128,
}

/// Count occurrences of `(part_a || part_b)` in `haystack` without ever concatenating `part_a` and
/// `part_b` into a single contiguous buffer in RAM (which would otherwise detect itself!).
fn count_split_needle(haystack: &[u8], part_a: &[u8], part_b: &[u8]) -> usize {
    let total_len = part_a.len() + part_b.len();
    if part_a.is_empty() || haystack.len() < total_len {
        return 0;
    }
    let mut hits = 0usize;
    let first = part_a[0];
    let limit = haystack.len() - total_len;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + part_a.len()] == part_a {
            if &haystack[i + part_a.len()..i + total_len] == part_b {
                hits += 1;
                i += total_len;
                continue;
            }
        }
        i += 1;
    }
    hits
}

#[cfg(windows)]
fn scan_own_process_ram(part_a: &[u8], part_b: &[u8]) -> (usize, usize, usize) {
    #[repr(C)]
    struct MemoryBasicInformation {
        base_address: usize,
        allocation_base: usize,
        allocation_protect: u32,
        partition_id: u16,
        region_size: usize,
        state: u32,
        protect: u32,
        mem_type: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn VirtualQueryEx(
            h_process: isize,
            lp_address: usize,
            lp_buffer: *mut MemoryBasicInformation,
            dw_length: usize,
        ) -> usize;
        fn ReadProcessMemory(
            h_process: isize,
            lp_base_address: usize,
            lp_buffer: *mut u8,
            n_size: usize,
            lp_number_of_bytes_read: *mut usize,
        ) -> i32;
    }

    const MEM_COMMIT: u32 = 0x1000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;

    let h = unsafe { GetCurrentProcess() };
    let mbi_sz = std::mem::size_of::<MemoryBasicInformation>();
    let mut addr: usize = 0;
    let mut total_bytes = 0usize;
    let mut regions = 0usize;
    let mut hits = 0usize;
    // Reusable scratch chunk (zeroed on drop by ZeroOnFree) capped at 4 MB so we never spike RAM.
    let mut chunk = vec![0u8; 4 * 1024 * 1024];
    let overlap = part_a.len() + part_b.len();

    loop {
        let mut mbi = MemoryBasicInformation {
            base_address: 0,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            mem_type: 0,
        };
        let got = unsafe { VirtualQueryEx(h, addr, &mut mbi, mbi_sz) };
        if got == 0 || mbi.region_size == 0 {
            break;
        }
        let readable = mbi.state == MEM_COMMIT
            && (mbi.protect & PAGE_GUARD) == 0
            && (mbi.protect & PAGE_NOACCESS) == 0
            && mbi.region_size <= 512 * 1024 * 1024;

        // Skip our own scratch buffer address range so we never double-count.
        let chunk_start = chunk.as_ptr() as usize;
        let chunk_end = chunk_start + chunk.len();
        let overlaps_scratch = mbi.base_address < chunk_end && (mbi.base_address + mbi.region_size) > chunk_start;

        if readable && !overlaps_scratch {
            regions += 1;
            let mut offset = 0usize;
            let step_overlap = overlap.saturating_sub(1);
            while offset < mbi.region_size {
                let to_read = (mbi.region_size - offset).min(chunk.len());
                let mut read_n = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(h, mbi.base_address + offset, chunk.as_mut_ptr(), to_read, &mut read_n)
                };
                if ok != 0 && read_n > 0 {
                    total_bytes += read_n;
                    hits += count_split_needle(&chunk[..read_n], part_a, part_b);
                }
                if to_read < chunk.len() {
                    break;
                }
                offset += chunk.len().saturating_sub(step_overlap).max(1);
            }
        }

        let Some(next) = mbi.base_address.checked_add(mbi.region_size) else { break };
        if next <= addr {
            break;
        }
        addr = next;
    }
    shred_bytes(&mut chunk);
    (hits, total_bytes, regions)
}

#[cfg(not(windows))]
fn scan_own_process_ram(_part_a: &[u8], _part_b: &[u8]) -> (usize, usize, usize) {
    (0, 0, 0)
}

/// Execute a live heap allocation + VirtualQuery memory scan before and after Shred.
pub fn run_live_shred_drill() -> ShredDrillReport {
    let t0 = Instant::now();
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(99142026);
    let mut part_a = format!("PBURN-CANARY-{stamp:X}-").into_bytes();
    let mut part_b = b"SECRET-PAYLOAD-7741".to_vec();

    // Plant 4 distinct live heap copies (including a reallocated String and a JSON-like byte Vec).
    let mut s1 = String::with_capacity(32);
    s1.push_str(&String::from_utf8_lossy(&part_a));
    s1.push_str(&String::from_utf8_lossy(&part_b));

    // Force a realloc move on s2 to prove ZeroOnFree wiped the abandoned small block too!
    let mut s2 = String::with_capacity(24);
    s2.push_str(&String::from_utf8_lossy(&part_a));
    s2.push_str(&String::from_utf8_lossy(&part_b));
    s2.push_str(&" ".repeat(4096));

    let mut s3 = format!("chat bubble: {}{}", String::from_utf8_lossy(&part_a), String::from_utf8_lossy(&part_b));

    let mut v4 = Vec::with_capacity(128);
    v4.extend_from_slice(b"attachment:");
    v4.extend_from_slice(&part_a);
    v4.extend_from_slice(&part_b);

    std::hint::black_box(&s1);
    std::hint::black_box(&s2);
    std::hint::black_box(&s3);
    std::hint::black_box(&v4);

    let (copies_before, bytes_scanned, regions_scanned) = scan_own_process_ram(&part_a, &part_b);

    // Now shred all 4 live buffers and drop them.
    shred_string(&mut s1);
    shred_string(&mut s2);
    shred_string(&mut s3);
    shred_bytes(&mut v4);
    drop(s1);
    drop(s2);
    drop(s3);
    drop(v4);

    let (copies_after, bytes_after, _) = scan_own_process_ram(&part_a, &part_b);
    shred_bytes(&mut part_a);
    shred_bytes(&mut part_b);

    let scanned_mb = (bytes_scanned.max(bytes_after) as f64) / (1024.0 * 1024.0);
    ShredDrillReport {
        ok: copies_before >= 4 && copies_after == 0,
        pid: std::process::id(),
        scanned_mb: (scanned_mb * 10.0).round() / 10.0,
        regions_scanned,
        copies_before,
        copies_after,
        elapsed_ms: t0.elapsed().as_millis(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_needle_scanner_finds_joined_halves_without_false_positives() {
        let hay = b"xxHELLO-WORLDyyHELLO-zzzHELLO-WORLD";
        assert_eq!(count_split_needle(hay, b"HELLO-", b"WORLD"), 2);
        assert_eq!(count_split_needle(hay, b"HELLO-", b"NOPE"), 0);
    }

    #[cfg(windows)]
    #[test]
    fn live_virtual_query_shred_drill_proves_zero_remnants() {
        let rep = run_live_shred_drill();
        assert!(rep.copies_before >= 4, "expected >=4 planted copies before shred, got {}", rep.copies_before);
        assert_eq!(rep.copies_after, 0, "expected 0 copies after shred, got {}", rep.copies_after);
        assert!(rep.ok);
    }
}
