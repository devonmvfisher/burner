// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Built-in zero-popup RAM-only microphone recorder for optional local Whisper servers.
//! Captures 16 kHz 16-bit mono PCM via Windows winmm.dll directly into a RAM Vec,
//! encodes a WAV header in memory, POSTs to an OpenAI-compatible `/v1/audio/transcriptions`
//! endpoint, and zeroes every audio byte before returning. Zero disk writes, zero OS popups.

use crate::secure::shred_bytes;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn build_wav_in_ram(pcm_bytes: &[u8], sample_rate: u32) -> Vec<u8> {
    let data_len = pcm_bytes.len() as u32;
    let riff_len = 36u32.saturating_add(data_len);
    let byte_rate = sample_rate * 2; // 16-bit mono
    let mut wav = Vec::with_capacity(44 + pcm_bytes.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_len.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(pcm_bytes);
    wav
}

#[cfg(windows)]
pub fn record_pcm_in_ram(stop_flag: Arc<AtomicBool>, max_secs: u32) -> Result<Vec<u8>, String> {
    #[repr(C)]
    struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }
    #[repr(C)]
    struct WaveHdr {
        lp_data: *mut u8,
        dw_buffer_length: u32,
        dw_bytes_recorded: u32,
        dw_user: usize,
        dw_flags: u32,
        dw_loops: u32,
        lp_next: *mut WaveHdr,
        reserved: usize,
    }
    #[link(name = "winmm")]
    extern "system" {
        fn waveInOpen(phwi: *mut isize, u_device_id: u32, pwfx: *const WaveFormatEx, dw_callback: usize, dw_instance: usize, fdw_open: u32) -> u32;
        fn waveInPrepareHeader(hwi: isize, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInAddBuffer(hwi: isize, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInStart(hwi: isize) -> u32;
        fn waveInStop(hwi: isize) -> u32;
        fn waveInReset(hwi: isize) -> u32;
        fn waveInUnprepareHeader(hwi: isize, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInClose(hwi: isize) -> u32;
    }

    const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
    const WHDR_DONE: u32 = 0x0000_0001;
    let sample_rate = 16_000u32;
    let cap = (sample_rate as usize) * 2 * (max_secs.clamp(1, 30) as usize);
    let mut buf = vec![0u8; cap];

    let fmt = WaveFormatEx {
        w_format_tag: 1,
        n_channels: 1,
        n_samples_per_sec: sample_rate,
        n_avg_bytes_per_sec: sample_rate * 2,
        n_block_align: 2,
        w_bits_per_sample: 16,
        cb_size: 0,
    };

    let mut hwi: isize = 0;
    let rc = unsafe { waveInOpen(&mut hwi, WAVE_MAPPER, &fmt, 0, 0, 0) };
    if rc != 0 {
        shred_bytes(&mut buf);
        return Err(format!("Could not open default microphone (winmm error {rc})."));
    }

    let mut hdr = Box::new(WaveHdr {
        lp_data: buf.as_mut_ptr(),
        dw_buffer_length: buf.len() as u32,
        dw_bytes_recorded: 0,
        dw_user: 0,
        dw_flags: 0,
        dw_loops: 0,
        lp_next: std::ptr::null_mut(),
        reserved: 0,
    });
    let hdr_ptr: *mut WaveHdr = &mut *hdr;

    let hdr_sz = std::mem::size_of::<WaveHdr>() as u32;
    unsafe {
        if waveInPrepareHeader(hwi, hdr_ptr, hdr_sz) != 0 {
            let _ = waveInClose(hwi);
            shred_bytes(&mut buf);
            return Err("Failed to prepare microphone buffer.".to_string());
        }
        if waveInAddBuffer(hwi, hdr_ptr, hdr_sz) != 0 || waveInStart(hwi) != 0 {
            let _ = waveInReset(hwi);
            let _ = waveInUnprepareHeader(hwi, hdr_ptr, hdr_sz);
            let _ = waveInClose(hwi);
            shred_bytes(&mut buf);
            return Err("Failed to start microphone capture.".to_string());
        }
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(max_secs.clamp(1, 30) as u64 + 2);
    while !stop_flag.load(Ordering::SeqCst)
        && std::time::Instant::now() < deadline
        && (unsafe { std::ptr::read_volatile(&(*hdr_ptr).dw_flags) } & WHDR_DONE) == 0
    {
        std::thread::sleep(Duration::from_millis(40));
    }

    let recorded = unsafe {
        let _ = waveInStop(hwi);
        let _ = waveInReset(hwi);
        let n = (std::ptr::read_volatile(&(*hdr_ptr).dw_bytes_recorded) as usize).min(buf.len());
        let _ = waveInUnprepareHeader(hwi, hdr_ptr, hdr_sz);
        let _ = waveInClose(hwi);
        n
    };

    if recorded < 1600 {
        shred_bytes(&mut buf);
        return Err("Recording too short. Click the mic, speak, then click again to send.".to_string());
    }
    let wav = build_wav_in_ram(&buf[..recorded], sample_rate);
    shred_bytes(&mut buf);
    Ok(wav)
}

#[cfg(not(windows))]
pub fn record_pcm_in_ram(_stop_flag: Arc<AtomicBool>, _max_secs: u32) -> Result<Vec<u8>, String> {
    Err("Built-in RAM microphone capture is Windows-only in this build.".to_string())
}

/// POST a RAM-only WAV buffer to a local Whisper `/v1/audio/transcriptions` endpoint and shred the audio immediately.
pub fn transcribe_whisper_ram(whisper_url: &str, api_key: &str, mut wav_bytes: Vec<u8>) -> Result<String, String> {
    let base = whisper_url.trim().trim_end_matches('/');
    let lower = base.to_ascii_lowercase();
    let is_loopback_or_lan = lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("http://100.")
        || lower.starts_with("https://");
    if !is_loopback_or_lan {
        shred_bytes(&mut wav_bytes);
        return Err("Burner privacy guard: Whisper endpoint must be loopback/Tailscale LAN or HTTPS.".to_string());
    }
    let url = if base.ends_with("/transcriptions") || base.ends_with("/inference") {
        base.to_string()
    } else {
        format!("{base}/v1/audio/transcriptions")
    };

    let boundary = "----PassageBurnerAudioBoundary9482";
    let mut body: Vec<u8> = Vec::with_capacity(wav_bytes.len() + 512);
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1\r\n").as_bytes());
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ram.wav\"\r\nContent-Type: audio/wav\r\n\r\n").as_bytes());
    body.extend_from_slice(&wav_bytes);
    shred_bytes(&mut wav_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let agent = ureq::AgentBuilder::new().max_idle_connections(0).redirects(0).build();
    let mut req = agent
        .post(&url)
        .set("Content-Type", &format!("multipart/form-data; boundary={boundary}"))
        .timeout(Duration::from_secs(60));
    if !api_key.trim().is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", api_key.trim()));
    }
    let resp = req.send_bytes(&body);
    shred_bytes(&mut body);

    let r = resp.map_err(|e| format!("Local Whisper server unreachable ({e}). Check Settings -> Addons."))?;
    use std::io::Read as _;
    let mut json_buf = Vec::new();
    r.into_reader()
        .take(1 << 20)
        .read_to_end(&mut json_buf)
        .map_err(|e| format!("Failed reading Whisper response: {e}"))?;
    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&json_buf);
    shred_bytes(&mut json_buf);
    let v = parsed.map_err(|e| format!("Invalid JSON from Whisper server: {e}"))?;
    v.get("text")
        .and_then(|t| t.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Whisper returned empty text.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_riff_wav_header_in_ram() {
        let wav = build_wav_in_ram(&[0u8; 320], 16_000);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(wav.len(), 44 + 320);
    }
}
