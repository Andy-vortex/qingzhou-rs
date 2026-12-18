//! Icons drawn in code.
//!
//! Tray: the boat of the previous version (sail and hull), coloured per state for a light or a
//! dark taskbar, with a small badge in the empty corner above the hull. States differ in the
//! badge's shape as well as in colour, so they stay apart for colour-blind users:
//! - disconnected: grey boat, no badge
//! - connecting: amber boat, open ring
//! - connected: teal boat, check in a green circle
//! - warning: amber boat, diamond with a bar
//! - error: red boat, triangle with "!"
//!
//! Application icon (windows, taskbar, installer): the same boat in white on a teal rounded
//! square. The files under `icons/` are generated from [`app_icon_rgba`]; a test keeps them
//! equal to it (see `app_icon_files`).

use crate::tray_model::TrayVisual;

/// Size used by the tests; the tray itself draws at [`tray_icon_px`].
#[cfg(test)]
pub const TRAY_ICON_SIZE: u32 = 32;

/// Small-icon size at 100 % scaling.
pub const TRAY_ICON_BASE_PX: u32 = 16;

/// Pixel size of the tray icon for a display scale factor: the system's small-icon size at that
/// scaling (16 at 100 %, 20 at 125 %, 24 at 150 %, 32 at 200 %), as the previous version drew
/// it, so Windows never has to shrink or stretch the bitmap. Nonsense scales count as 100 %.
pub fn tray_icon_px(scale: f64) -> u32 {
    let scale = if scale.is_finite() && (1.0..=8.0).contains(&scale) {
        scale
    } else {
        1.0
    };
    (f64::from(TRAY_ICON_BASE_PX) * scale).round() as u32
}

type Rgba = [u8; 4];

const TEAL: Rgba = [0x2A, 0x6B, 0x68, 0xFF];
const WHITE: Rgba = [0xFF, 0xFF, 0xFF, 0xFF];

/// Supersampling grid per pixel edge (4x4 samples) for smooth edges.
const SAMPLES: u32 = 4;

const fn rgb(hex: u32) -> Rgba {
    [(hex >> 16) as u8, (hex >> 8) as u8, hex as u8, 0xFF]
}

/// Boat colour per state and taskbar (values of the previous version).
fn boat_colour(visual: TrayVisual, light_taskbar: bool) -> Rgba {
    match (visual, light_taskbar) {
        (TrayVisual::Connected, true) => rgb(0x2A6B68),
        (TrayVisual::Connected, false) => rgb(0x6FB3A5),
        (TrayVisual::Warning | TrayVisual::Connecting, true) => rgb(0xA86F0C),
        (TrayVisual::Warning | TrayVisual::Connecting, false) => rgb(0xE2A02E),
        (TrayVisual::Error, true) => rgb(0xC8402B),
        (TrayVisual::Error, false) => rgb(0xE5644E),
        (TrayVisual::Disconnected, true) => rgb(0x767B78),
        (TrayVisual::Disconnected, false) => rgb(0x9AA09C),
    }
}

/// RGBA8 pixels, row-major, `size * size * 4` bytes, for a light or a dark taskbar.
pub fn tray_icon_rgba(visual: TrayVisual, light_taskbar: bool, size: u32) -> Vec<u8> {
    let boat = Boat::new();
    render(size, |x, y| {
        // The artwork is laid out on a 16-unit grid.
        let (u, v) = ((x + 1.0) * 8.0, (y + 1.0) * 8.0);
        badge(visual, light_taskbar, u, v).or_else(|| {
            boat.contains(u, v)
                .then(|| boat_colour(visual, light_taskbar))
        })
    })
}

/// Application icon: the tray's boat in white on a teal rounded square.
pub fn app_icon_rgba(size: u32) -> Vec<u8> {
    let boat = Boat::new();
    render(size, |x, y| app_shape(&boat, x, y))
}

/* ---------------- Geometry (16-unit grid) ---------------- */

type Point = (f64, f64);

/// Flattens a cubic Bézier segment (without its start point).
fn cubic(p0: Point, p1: Point, p2: Point, p3: Point, out: &mut Vec<Point>) {
    const STEPS: u32 = 24;
    for i in 1..=STEPS {
        let t = f64::from(i) / f64::from(STEPS);
        let s = 1.0 - t;
        let a = s * s * s;
        let b = 3.0 * s * s * t;
        let c = 3.0 * s * t * t;
        let d = t * t * t;
        out.push((
            a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0,
            a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1,
        ));
    }
}

/// Even-odd point-in-polygon test.
fn inside(polygon: &[Point], (x, y): Point) -> bool {
    let mut result = false;
    let mut previous = polygon.last().copied().unwrap_or((0.0, 0.0));
    for &(px, py) in polygon {
        let (qx, qy) = previous;
        if (py > y) != (qy > y) && x < (qx - px) * (y - py) / (qy - py) + px {
            result = !result;
        }
        previous = (px, py);
    }
    result
}

/// Distance from a point to a segment.
fn segment_distance((x, y): Point, (ax, ay): Point, (bx, by): Point) -> f64 {
    let (dx, dy) = (bx - ax, by - ay);
    let length = dx * dx + dy * dy;
    let t = if length > 0.0 {
        (((x - ax) * dx + (y - ay) * dy) / length).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let (cx, cy) = (ax + t * dx, ay + t * dy);
    ((x - cx).powi(2) + (y - cy).powi(2)).sqrt()
}

/// A round-capped stroke of `width` along the polyline.
fn on_stroke(points: &[Point], width: f64, p: Point) -> bool {
    points
        .windows(2)
        .any(|w| matches!(w, [a, b] if segment_distance(p, *a, *b) <= width / 2.0))
}

/// Inside the polygon, or within `stroke / 2` of its outline (a filled shape with a pen).
fn filled_with_pen(polygon: &[Point], stroke: f64, p: Point) -> bool {
    if inside(polygon, p) {
        return true;
    }
    let mut closed = polygon.to_vec();
    if let Some(first) = polygon.first() {
        closed.push(*first);
    }
    on_stroke(&closed, stroke, p)
}

fn distance(a: Point, b: Point) -> f64 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

/// The boat: sail and hull outlines of the previous version, flattened once.
struct Boat {
    sail: Vec<Point>,
    hull: Vec<Point>,
}

impl Boat {
    fn new() -> Self {
        // M 7.5,1 C 12.3,2.6 13.5,7.7 8.6,10 C 8.9,7.6 8.8,4.1 7.5,1 Z
        let mut sail = vec![(7.5, 1.0)];
        cubic((7.5, 1.0), (12.3, 2.6), (13.5, 7.7), (8.6, 10.0), &mut sail);
        cubic((8.6, 10.0), (8.9, 7.6), (8.8, 4.1), (7.5, 1.0), &mut sail);
        // M 0.4,9.8 C 4.5,11.1 10.2,10.9 15.6,8 C 14.6,12 11.6,14.4 8,14.4
        //   C 4.5,14.4 1.8,12.9 0.4,9.8 Z
        let mut hull = vec![(0.4, 9.8)];
        cubic(
            (0.4, 9.8),
            (4.5, 11.1),
            (10.2, 10.9),
            (15.6, 8.0),
            &mut hull,
        );
        cubic(
            (15.6, 8.0),
            (14.6, 12.0),
            (11.6, 14.4),
            (8.0, 14.4),
            &mut hull,
        );
        cubic((8.0, 14.4), (4.5, 14.4), (1.8, 12.9), (0.4, 9.8), &mut hull);
        Self { sail, hull }
    }

    fn contains(&self, u: f64, v: f64) -> bool {
        inside(&self.sail, (u, v)) || inside(&self.hull, (u, v))
    }
}

/// The state badge in the upper-left corner, if the point is on it.
fn badge(visual: TrayVisual, light_taskbar: bool, u: f64, v: f64) -> Option<Rgba> {
    let p = (u, v);
    let centre = (3.3, 3.5);
    match visual {
        TrayVisual::Disconnected => None,
        TrayVisual::Connected => {
            if distance(p, centre) > 3.2 {
                return None;
            }
            let check = [(1.85, 3.6), (2.9, 4.65), (4.8, 2.55)];
            Some(if on_stroke(&check, 1.15, p) {
                WHITE
            } else if light_taskbar {
                rgb(0x2E8B3D)
            } else {
                rgb(0x3FA14E)
            })
        }
        TrayVisual::Connecting => {
            // An open ring: "in progress". Gap in the upper-right quarter.
            let r = distance(p, centre);
            let on_ring = (r - 2.55).abs() <= 0.7;
            let in_gap = u > centre.0 && v < centre.1;
            (on_ring && !in_gap).then_some(rgb(0xE2A02E))
        }
        TrayVisual::Warning => {
            let diamond = [(3.3, 0.35), (6.45, 3.5), (3.3, 6.65), (0.15, 3.5)];
            if !filled_with_pen(&diamond, 0.7, p) {
                return None;
            }
            Some(if on_stroke(&[(1.9, 3.5), (4.7, 3.5)], 1.2, p) {
                rgb(0x3B2A06)
            } else {
                rgb(0xE2A02E)
            })
        }
        TrayVisual::Error => {
            let triangle = [(3.3, 0.6), (6.5, 6.5), (0.1, 6.5)];
            if !filled_with_pen(&triangle, 1.0, p) {
                return None;
            }
            let mark =
                on_stroke(&[(3.3, 2.6), (3.3, 4.4)], 1.1, p) || distance(p, (3.3, 5.55)) <= 0.55;
            Some(if mark { WHITE } else { rgb(0xD2442D) })
        }
    }
}

/// Part of the boat's 16-unit grid that spans the icon's half width: the boat takes about 60 %
/// of the square, centred (its outline spans 0.4 to 15.6 across and 1 to 14.4 down).
const APP_BOAT_SCALE: f64 = 0.62;
/// Vertical centre of the boat on its grid.
const APP_BOAT_CENTRE_V: f64 = 7.7;

fn app_shape(boat: &Boat, x: f64, y: f64) -> Option<Rgba> {
    // Rounded square, corner radius 0.4 (in normalised units), margin 0.06.
    let edge = 0.94;
    let radius = 0.4;
    let qx = (x.abs() - (edge - radius)).max(0.0);
    let qy = (y.abs() - (edge - radius)).max(0.0);
    if (qx * qx + qy * qy).sqrt() > radius {
        return None;
    }
    let u = 8.0 + x * 8.0 / APP_BOAT_SCALE;
    let v = APP_BOAT_CENTRE_V + y * 8.0 / APP_BOAT_SCALE;
    Some(if boat.contains(u, v) { WHITE } else { TEAL })
}

/// Renders `shape` (normalised coordinates `-1..1`, origin at the centre) with supersampling.
fn render(size: u32, shape: impl Fn(f64, f64) -> Option<Rgba>) -> Vec<u8> {
    let size = size.max(1);
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    let total = f64::from(SAMPLES * SAMPLES);
    for py in 0..size {
        for px in 0..size {
            let mut acc = [0f64; 4];
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let fx = f64::from(px) + (f64::from(sx) + 0.5) / f64::from(SAMPLES);
                    let fy = f64::from(py) + (f64::from(sy) + 0.5) / f64::from(SAMPLES);
                    let x = fx / f64::from(size) * 2.0 - 1.0;
                    let y = fy / f64::from(size) * 2.0 - 1.0;
                    if let Some(c) = shape(x, y) {
                        let a = f64::from(c[3]) / 255.0;
                        acc[0] += f64::from(c[0]) * a;
                        acc[1] += f64::from(c[1]) * a;
                        acc[2] += f64::from(c[2]) * a;
                        acc[3] += a;
                    }
                }
            }
            let coverage = acc[3] / total;
            if acc[3] > 0.0 {
                // Straight (non-premultiplied) alpha.
                out.push((acc[0] / acc[3]).round() as u8);
                out.push((acc[1] / acc[3]).round() as u8);
                out.push((acc[2] / acc[3]).round() as u8);
            } else {
                out.extend_from_slice(&[0, 0, 0]);
            }
            out.push((coverage * 255.0).round() as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<(TrayVisual, bool)> {
        TrayVisual::ALL
            .iter()
            .flat_map(|v| [(*v, true), (*v, false)])
            .collect()
    }

    fn alpha(visual: TrayVisual, light: bool) -> Vec<u8> {
        tray_icon_rgba(visual, light, TRAY_ICON_SIZE)
            .chunks(4)
            .map(|p| p.get(3).copied().unwrap_or(0))
            .collect()
    }

    /// Alpha of the badge corner only (upper-left 7 x 7 units), where the states differ.
    fn badge_mask(visual: TrayVisual) -> Vec<u8> {
        let corner = (TRAY_ICON_SIZE * 7 / 16) as usize;
        alpha(visual, true)
            .chunks(TRAY_ICON_SIZE as usize)
            .take(corner)
            .flat_map(|row| row.iter().take(corner).copied().collect::<Vec<_>>())
            .collect()
    }

    #[test]
    fn buffers_have_expected_length() {
        for (v, light) in all() {
            assert_eq!(
                tray_icon_rgba(v, light, TRAY_ICON_SIZE).len(),
                (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize
            );
        }
        assert_eq!(app_icon_rgba(16).len(), 16 * 16 * 4);
        assert_eq!(tray_icon_rgba(TrayVisual::Connected, true, 0).len(), 4);
    }

    #[test]
    fn all_ten_icons_are_distinct() {
        let images: Vec<Vec<u8>> = all()
            .iter()
            .map(|(v, light)| tray_icon_rgba(*v, *light, TRAY_ICON_SIZE))
            .collect();
        for i in 0..images.len() {
            for j in (i + 1)..images.len() {
                assert_ne!(images[i], images[j], "{:?} vs {:?}", all()[i], all()[j]);
            }
        }
    }

    #[test]
    fn states_differ_in_shape_not_only_colour() {
        let masks: Vec<Vec<u8>> = TrayVisual::ALL.iter().map(|v| badge_mask(*v)).collect();
        for i in 0..masks.len() {
            for j in (i + 1)..masks.len() {
                assert_ne!(
                    masks[i],
                    masks[j],
                    "{:?} and {:?} have the same badge shape",
                    TrayVisual::ALL[i],
                    TrayVisual::ALL[j]
                );
            }
        }
        // Disconnected has no badge at all.
        assert!(badge_mask(TrayVisual::Disconnected).iter().all(|a| *a == 0));
    }

    #[test]
    fn the_boat_is_the_same_shape_in_every_state() {
        // Lower half (the hull) has the same coverage everywhere.
        let lower = |v| -> Vec<u8> {
            let half = (TRAY_ICON_SIZE * TRAY_ICON_SIZE / 2) as usize;
            alpha(v, true).split_off(half)
        };
        let reference = lower(TrayVisual::Disconnected);
        for v in TrayVisual::ALL {
            assert_eq!(lower(v), reference, "{v:?}");
        }
        assert!(reference.contains(&255));
    }

    #[test]
    fn light_and_dark_taskbars_use_their_own_colours() {
        for v in TrayVisual::ALL {
            assert_ne!(boat_colour(v, true), boat_colour(v, false), "{v:?}");
        }
        // The previous version's values.
        assert_eq!(boat_colour(TrayVisual::Connected, true), rgb(0x2A6B68));
        assert_eq!(boat_colour(TrayVisual::Error, false), rgb(0xE5644E));
    }

    #[test]
    fn tray_size_follows_the_scale_factor() {
        assert_eq!(tray_icon_px(1.0), 16);
        assert_eq!(tray_icon_px(1.25), 20);
        assert_eq!(tray_icon_px(1.5), 24);
        assert_eq!(tray_icon_px(1.75), 28);
        assert_eq!(tray_icon_px(2.0), 32);
        assert_eq!(tray_icon_px(3.0), 48);
        // Below 100 % or nonsense: the 100 % size.
        assert_eq!(tray_icon_px(0.5), 16);
        assert_eq!(tray_icon_px(f64::NAN), 16);
        assert_eq!(tray_icon_px(f64::INFINITY), 16);
        // Every size renders a full, distinct set.
        for px in [16, 20, 24, 32] {
            let a = tray_icon_rgba(TrayVisual::Connected, true, px);
            let b = tray_icon_rgba(TrayVisual::Error, true, px);
            assert_eq!(a.len(), (px * px * 4) as usize);
            assert_ne!(a, b);
        }
    }

    /// The application icon files under `icons/` and the sizes they hold (the paths
    /// `tauri.conf.json` names). `icon.ico` serves the executable, the windows and the installer.
    const PNG_FILES: [(&str, u32); 4] = [
        ("32x32.png", 32),
        ("128x128.png", 128),
        ("128x128@2x.png", 256),
        ("icon.png", 512),
    ];
    const ICO_FILE: &str = "icon.ico";
    const ICO_SIZES: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];
    /// Set to rewrite the files from the code after an intended change of the drawing.
    const UPDATE_ENV: &str = "QZ_UPDATE_APP_ICONS";

    fn icon_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("icons")
    }

    fn write_icon_files() -> std::io::Result<()> {
        use std::io::BufWriter;
        let dir = icon_dir();
        std::fs::create_dir_all(&dir)?;
        for (name, size) in PNG_FILES {
            let image = ico::IconImage::from_rgba_data(size, size, app_icon_rgba(size));
            image.write_png(BufWriter::new(std::fs::File::create(dir.join(name))?))?;
        }
        let mut ico_dir = ico::IconDir::new(ico::ResourceType::Icon);
        for size in ICO_SIZES {
            let image = ico::IconImage::from_rgba_data(size, size, app_icon_rgba(size));
            ico_dir.add_entry(ico::IconDirEntry::encode(&image)?);
        }
        ico_dir.write(BufWriter::new(std::fs::File::create(dir.join(ICO_FILE))?))
    }

    fn read(name: &str) -> std::io::Cursor<Vec<u8>> {
        match std::fs::read(icon_dir().join(name)) {
            Ok(bytes) => std::io::Cursor::new(bytes),
            Err(e) => panic!("icons/{name}: {e}"),
        }
    }

    /// The committed icon files are exactly what the code draws (compared pixel by pixel after
    /// decoding). Regenerate with `QZ_UPDATE_APP_ICONS=1 cargo test -p qingzhou-app app_icon`.
    #[test]
    fn app_icon_files() {
        if std::env::var_os(UPDATE_ENV).is_some()
            && let Err(e) = write_icon_files()
        {
            panic!("writing the icon files failed: {e}");
        }
        let hint = "icons/ differ from icons::app_icon_rgba; regenerate with QZ_UPDATE_APP_ICONS=1";
        for (name, size) in PNG_FILES {
            let image = match ico::IconImage::read_png(read(name)) {
                Ok(image) => image,
                Err(e) => panic!("icons/{name}: {e}"),
            };
            assert_eq!((image.width(), image.height()), (size, size), "{name}");
            assert!(
                image.rgba_data() == app_icon_rgba(size).as_slice(),
                "{name}: {hint}"
            );
        }
        let dir = match ico::IconDir::read(read(ICO_FILE)) {
            Ok(dir) => dir,
            Err(e) => panic!("icons/{ICO_FILE}: {e}"),
        };
        let mut sizes = Vec::new();
        for entry in dir.entries() {
            let image = match entry.decode() {
                Ok(image) => image,
                Err(e) => panic!("icons/{ICO_FILE}: {e}"),
            };
            let size = image.width();
            assert_eq!(image.height(), size);
            assert!(
                image.rgba_data() == app_icon_rgba(size).as_slice(),
                "{ICO_FILE} at {size}: {hint}"
            );
            sizes.push(size);
        }
        assert_eq!(sizes, ICO_SIZES);
    }

    #[test]
    fn the_application_icon_shows_the_boat() {
        let size = 64;
        let image = app_icon_rgba(size);
        let pixel = |x: u32, y: u32| {
            let i = ((y * size + x) * 4) as usize;
            image.get(i..i + 4).map(<[u8]>::to_vec).unwrap_or_default()
        };
        // The middle of the hull is white, the space beside the sail teal, the corner clear.
        assert_eq!(pixel(32, 44), WHITE.to_vec());
        assert_eq!(pixel(14, 16), TEAL.to_vec());
        assert_eq!(pixel(0, 0).get(3), Some(&0));
    }

    #[test]
    fn corners_are_transparent() {
        for (v, light) in all() {
            let img = tray_icon_rgba(v, light, TRAY_ICON_SIZE);
            assert_eq!(
                img.get(3),
                Some(&0),
                "{v:?} top-left corner should be transparent"
            );
            let last = img.len() - 1;
            assert_eq!(img.get(last), Some(&0), "{v:?} bottom-right corner");
        }
        assert_eq!(app_icon_rgba(64).get(3), Some(&0));
    }
}
