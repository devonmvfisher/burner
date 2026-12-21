// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Devon Fisher

//! Procedural 32x32 RGBA app icon for Passage Burner (obsidian shield with crimson flame).

use eframe::egui::IconData;
use std::sync::Arc;

pub fn app_icon() -> Arc<IconData> {
    let w = 32usize;
    let h = 32usize;
    let mut rgba = vec![0u8; w * h * 4];

    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            let fx = (x as f32 - 15.5) / 15.5;
            let fy = (y as f32 - 15.5) / 15.5;

            // Rounded square dark badge
            let ax = fx.abs();
            let ay = fy.abs();
            let in_badge = ax <= 0.92 && ay <= 0.92 && ((ax - 0.62).max(0.0).hypot((ay - 0.62).max(0.0)) <= 0.30);
            if !in_badge {
                continue;
            }

            // Border highlight
            let on_edge = ax >= 0.84 || ay >= 0.84 || ((ax - 0.62).max(0.0).hypot((ay - 0.62).max(0.0)) >= 0.23);

            // Stylized flame teardrop centered at (0, 0.08)
            let flame_y = (fy - 0.12) / 0.66;
            let width_at_y = if flame_y < -0.95 || flame_y > 0.85 {
                0.0
            } else {
                let t = (flame_y + 0.95) / 1.80; // 0 at tip, 1 at bottom
                let curve = (t * std::f32::consts::PI).sin().powf(0.75) * 0.52;
                curve * (0.4 + 0.6 * t)
            };
            let in_flame = fx.abs() < width_at_y;
            let in_core = fx.abs() < width_at_y * 0.45 && flame_y > -0.15 && flame_y < 0.72;

            // Subtle shred lines cutting horizontally across the bottom of the flame
            let shred_cut = in_flame && (y == 22 || y == 25);

            let (r, g, b, a) = if shred_cut {
                (16, 16, 20, 255)
            } else if in_core {
                (255, 210, 110, 255)
            } else if in_flame {
                (232, 68, 52, 255)
            } else if on_edge {
                (75, 36, 36, 255)
            } else {
                (16, 16, 20, 255)
            };

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }

    Arc::new(IconData { rgba, width: w as u32, height: h as u32 })
}
