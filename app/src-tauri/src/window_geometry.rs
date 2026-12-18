//! Remembering and restoring the main window's position and size.
//!
//! Positions are stored in physical pixels (virtual-desktop coordinates); sizes in logical
//! pixels so they survive DPI changes. On restore the saved rectangle is checked against the
//! monitors present *now*: if its title strip is no longer reachable (monitor unplugged,
//! resolution changed) the window is re-centred on the primary monitor.

use serde::{Deserialize, Serialize};

/// Current file format version.
pub const FORMAT_VERSION: u32 = 1;

/// Height of the strip at the top of the window that must stay reachable for dragging (logical).
pub const TITLE_STRIP: f64 = 40.0;
/// How much of that strip must be visible on some monitor, in logical pixels.
pub const MIN_VISIBLE_WIDTH: f64 = 120.0;
pub const MIN_VISIBLE_HEIGHT: f64 = 24.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SavedWindow {
    pub version: u32,
    /// Outer top-left corner, physical pixels.
    pub x: i32,
    pub y: i32,
    /// Inner size, logical pixels.
    pub width: f64,
    pub height: f64,
    pub maximized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    fn right(&self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }
    fn bottom(&self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }
    fn intersection_area(&self, other: &Rect) -> (i64, i64) {
        let w = self.right().min(other.right()) - i64::from(self.x.max(other.x));
        let h = self.bottom().min(other.bottom()) - i64::from(self.y.max(other.y));
        (w.max(0), h.max(0))
    }
    fn contains_point(&self, x: i64, y: i64) -> bool {
        x >= i64::from(self.x) && x < self.right() && y >= i64::from(self.y) && y < self.bottom()
    }
}

/// A monitor as seen now: its work area (excluding the taskbar) and DPI scale.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Screen {
    pub work_area: Rect,
    pub scale: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub default_width: f64,
    pub default_height: f64,
    pub min_width: f64,
    pub min_height: f64,
}

/// Where and how big to make the window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    /// Physical outer position; `None` lets the platform centre the window.
    pub position: Option<(i32, i32)>,
    /// Logical inner size.
    pub width: f64,
    pub height: f64,
    pub maximized: bool,
}

/// Sanity checks for a value read from disk.
pub fn is_plausible(saved: &SavedWindow) -> bool {
    saved.version == FORMAT_VERSION
        && saved.width.is_finite()
        && saved.height.is_finite()
        && saved.width >= 100.0
        && saved.height >= 100.0
        && saved.width <= 20_000.0
        && saved.height <= 20_000.0
}

/// Decide the initial placement. `primary` indexes into `screens`.
pub fn plan(
    saved: Option<&SavedWindow>,
    screens: &[Screen],
    primary: Option<usize>,
    limits: &Limits,
) -> Placement {
    let saved = saved.filter(|s| is_plausible(s));
    let (want_w, want_h, maximized) = match saved {
        Some(s) => (s.width, s.height, s.maximized),
        None => (limits.default_width, limits.default_height, false),
    };

    let host = saved.and_then(|s| reachable_screen(s.x, s.y, s.width, screens));
    if let (Some(s), Some(screen)) = (saved, host) {
        let (w, h) = fit_size(want_w, want_h, screen, limits);
        let (x, y) = keep_inside(s.x, s.y, w, h, screen);
        return Placement {
            position: Some((x, y)),
            width: w,
            height: h,
            maximized,
        };
    }

    let target = primary
        .and_then(|i| screens.get(i))
        .or_else(|| screens.first());
    match target {
        Some(screen) => {
            let (w, h) = fit_size(want_w, want_h, screen, limits);
            Placement {
                position: Some(centre(w, h, screen)),
                width: w,
                height: h,
                maximized,
            }
        }
        None => Placement {
            position: None,
            width: want_w.max(limits.min_width),
            height: want_h.max(limits.min_height),
            maximized,
        },
    }
}

/// True when a window at this physical position and logical width can still be grabbed.
pub fn is_reachable(x: i32, y: i32, width: f64, screens: &[Screen]) -> bool {
    reachable_screen(x, y, width, screens).is_some()
}

/// The monitor that shows enough of the window's title strip, preferring the one that holds
/// the strip's centre.
fn reachable_screen(x: i32, y: i32, logical_width: f64, screens: &[Screen]) -> Option<&Screen> {
    let mut best: Option<(&Screen, i64)> = None;
    for screen in screens {
        let scale = sane_scale(screen.scale);
        let strip = Rect {
            x,
            y,
            width: to_physical(logical_width, scale),
            height: to_physical(TITLE_STRIP, scale),
        };
        let (w, h) = strip.intersection_area(&screen.work_area);
        if w < i64::from(to_physical(MIN_VISIBLE_WIDTH, scale))
            || h < i64::from(to_physical(MIN_VISIBLE_HEIGHT, scale))
        {
            continue;
        }
        let centre_x = i64::from(x) + i64::from(strip.width) / 2;
        let centre_y = i64::from(y) + i64::from(strip.height) / 2;
        let score = if screen.work_area.contains_point(centre_x, centre_y) {
            i64::MAX
        } else {
            w * h
        };
        if best.is_none_or(|(_, s)| score > s) {
            best = Some((screen, score));
        }
    }
    best.map(|(screen, _)| screen)
}

/// Clamp a logical size to the minimum and to the screen's work area.
fn fit_size(width: f64, height: f64, screen: &Screen, limits: &Limits) -> (f64, f64) {
    let scale = sane_scale(screen.scale);
    let max_w = f64::from(screen.work_area.width) / scale;
    let max_h = f64::from(screen.work_area.height) / scale;
    let w = width.max(limits.min_width).min(max_w.max(limits.min_width));
    let h = height
        .max(limits.min_height)
        .min(max_h.max(limits.min_height));
    (w.round(), h.round())
}

/// Shift the window so it lies inside the work area where it fits.
fn keep_inside(x: i32, y: i32, width: f64, height: f64, screen: &Screen) -> (i32, i32) {
    let scale = sane_scale(screen.scale);
    let area = screen.work_area;
    let w = i64::from(to_physical(width, scale));
    let h = i64::from(to_physical(height, scale));
    let max_x = (area.right() - w).max(i64::from(area.x));
    let max_y = (area.bottom() - h).max(i64::from(area.y));
    let nx = i64::from(x).clamp(i64::from(area.x), max_x);
    let ny = i64::from(y).clamp(i64::from(area.y), max_y);
    (clamp_i32(nx), clamp_i32(ny))
}

fn centre(width: f64, height: f64, screen: &Screen) -> (i32, i32) {
    let scale = sane_scale(screen.scale);
    let area = screen.work_area;
    let w = i64::from(to_physical(width, scale));
    let h = i64::from(to_physical(height, scale));
    let x = i64::from(area.x) + ((i64::from(area.width) - w) / 2).max(0);
    let y = i64::from(area.y) + ((i64::from(area.height) - h) / 2).max(0);
    (clamp_i32(x), clamp_i32(y))
}

fn sane_scale(scale: f64) -> f64 {
    if (0.5..=8.0).contains(&scale) {
        scale
    } else {
        1.0
    }
}

fn to_physical(logical: f64, scale: f64) -> u32 {
    let v = (logical * scale).round();
    if v.is_finite() && v > 0.0 {
        v.min(f64::from(u32::MAX)) as u32
    } else {
        0
    }
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        default_width: 976.0,
        default_height: 680.0,
        min_width: 776.0,
        min_height: 600.0,
    };

    fn screen(x: i32, y: i32, w: u32, h: u32, scale: f64) -> Screen {
        Screen {
            work_area: Rect {
                x,
                y,
                width: w,
                height: h,
            },
            scale,
        }
    }

    fn saved(x: i32, y: i32, w: f64, h: f64) -> SavedWindow {
        SavedWindow {
            version: FORMAT_VERSION,
            x,
            y,
            width: w,
            height: h,
            maximized: false,
        }
    }

    #[test]
    fn first_run_centres_default_size_on_primary() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        let p = plan(None, &screens, Some(0), &LIMITS);
        assert_eq!(p.width, 976.0);
        assert_eq!(p.height, 680.0);
        assert_eq!(p.position, Some(((1920 - 976) / 2, (1040 - 680) / 2)));
        assert!(!p.maximized);
    }

    #[test]
    fn saved_position_on_existing_monitor_is_kept() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        let s = saved(100, 50, 1000.0, 700.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some((100, 50)));
        assert_eq!((p.width, p.height), (1000.0, 700.0));
    }

    #[test]
    fn window_on_removed_monitor_moves_to_primary() {
        // Saved on a second monitor to the right, which is gone now.
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        let s = saved(2200, 100, 1000.0, 700.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some(((1920 - 1000) / 2, (1040 - 700) / 2)));
    }

    #[test]
    fn window_on_second_monitor_with_other_dpi_is_kept() {
        let screens = [
            screen(0, 0, 1920, 1040, 1.0),
            screen(1920, 0, 3840, 2100, 2.0),
        ];
        let s = saved(2400, 200, 1000.0, 700.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some((2400, 200)));
        assert_eq!((p.width, p.height), (1000.0, 700.0));
    }

    #[test]
    fn title_strip_above_screen_is_not_reachable() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        // Title strip entirely above the top edge; the body would be visible but not grabbable.
        let s = saved(100, -300, 1000.0, 700.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some(((1920 - 1000) / 2, (1040 - 700) / 2)));
    }

    #[test]
    fn mostly_off_screen_but_grabbable_is_pulled_inside() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        // 200 px of the strip visible at the right edge.
        let s = saved(1720, 100, 1000.0, 700.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some((1920 - 1000, 100)));
    }

    #[test]
    fn sliver_is_not_enough() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        // Only 50 px of the strip remain visible: less than MIN_VISIBLE_WIDTH.
        let s = saved(1870, 100, 1000.0, 700.0);
        assert!(!is_reachable(s.x, s.y, s.width, &screens));
    }

    #[test]
    fn size_is_clamped_to_smaller_screen_and_minimum() {
        let screens = [screen(0, 0, 1366, 728, 1.0)];
        let s = saved(0, 0, 3000.0, 2000.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!((p.width, p.height), (1366.0, 728.0));

        let tiny = saved(0, 0, 200.0, 150.0);
        let p = plan(Some(&tiny), &screens, Some(0), &LIMITS);
        assert_eq!((p.width, p.height), (776.0, 600.0));
    }

    #[test]
    fn high_dpi_work_area_limits_logical_size() {
        // 2560x1400 physical at 200% is 1280x700 logical.
        let screens = [screen(0, 0, 2560, 1400, 2.0)];
        let s = saved(0, 0, 1500.0, 900.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!((p.width, p.height), (1280.0, 700.0));
    }

    #[test]
    fn maximized_flag_survives() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        let mut s = saved(10, 10, 1000.0, 700.0);
        s.maximized = true;
        assert!(plan(Some(&s), &screens, Some(0), &LIMITS).maximized);
    }

    #[test]
    fn implausible_saved_data_is_ignored() {
        let screens = [screen(0, 0, 1920, 1040, 1.0)];
        let mut s = saved(10, 10, f64::NAN, 700.0);
        assert_eq!(
            plan(Some(&s), &screens, Some(0), &LIMITS),
            plan(None, &screens, Some(0), &LIMITS)
        );
        s = saved(10, 10, 1000.0, 700.0);
        s.version = 99;
        assert_eq!(
            plan(Some(&s), &screens, Some(0), &LIMITS),
            plan(None, &screens, Some(0), &LIMITS)
        );
    }

    #[test]
    fn no_monitors_lets_platform_decide() {
        let p = plan(None, &[], None, &LIMITS);
        assert_eq!(p.position, None);
        assert_eq!((p.width, p.height), (976.0, 680.0));
    }

    #[test]
    fn negative_coordinates_on_left_monitor() {
        let screens = [
            screen(0, 0, 1920, 1040, 1.0),
            screen(-1280, 0, 1280, 984, 1.0),
        ];
        let s = saved(-1200, 40, 900.0, 650.0);
        let p = plan(Some(&s), &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some((-1200, 40)));
    }

    #[test]
    fn bad_scale_falls_back_to_one() {
        let screens = [screen(0, 0, 1920, 1040, f64::NAN)];
        let p = plan(None, &screens, Some(0), &LIMITS);
        assert_eq!(p.position, Some(((1920 - 976) / 2, (1040 - 680) / 2)));
    }

    #[test]
    fn missing_primary_index_uses_first_screen() {
        let screens = [screen(100, 100, 1920, 1040, 1.0)];
        let p = plan(None, &screens, Some(7), &LIMITS);
        assert_eq!(
            p.position,
            Some((100 + (1920 - 976) / 2, 100 + (1040 - 680) / 2))
        );
    }
}
