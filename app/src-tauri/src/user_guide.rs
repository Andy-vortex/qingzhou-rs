//! `qz_user_guide`: the user guide installed next to the shell, for reading inside the window
//! (no other program is started).
//!
//! The path is the shell's own: the directory of its executable joined with a fixed file name.
//! Nothing from the page takes part in it. While developing there is no such file next to the
//! executable, and the answer is "not found"; no other place is searched.

use std::io::Read;
use std::path::Path;

use serde::Serialize;

/// The guide's file name at the top of the installation directory (packaging's
/// `$UserGuideName` in `build.ps1`).
pub const USER_GUIDE_FILE: &str = "使用说明.txt";

/// Largest guide read, in bytes.
pub const USER_GUIDE_MAX_BYTES: u64 = 1024 * 1024;

/// Payload of `qz_user_guide`: `{ "text": string }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserGuide {
    /// The guide without a byte-order mark, lines ending in `\n`.
    pub text: String,
}

/// UTF-8 text without its byte-order mark and with `\r\n` and lone `\r` turned into `\n`;
/// `None` when it is not valid UTF-8.
pub fn normalise(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Some(text.replace("\r\n", "\n").replace('\r', "\n"))
}

/// Reads the guide from `dir`. `None` when it is missing, not a file, larger than
/// [`USER_GUIDE_MAX_BYTES`], unreadable or not valid UTF-8.
pub fn read_from(dir: &Path) -> Option<UserGuide> {
    let path = dir.join(USER_GUIDE_FILE);
    let file = std::fs::File::open(&path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > USER_GUIDE_MAX_BYTES {
        return None;
    }
    // Bounded again while reading, in case the file grew after the size was looked at.
    let mut bytes = Vec::new();
    file.take(USER_GUIDE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > USER_GUIDE_MAX_BYTES {
        return None;
    }
    normalise(&bytes).map(|text| UserGuide { text })
}

/// Reads the guide next to the running executable.
pub fn read_installed() -> Option<UserGuide> {
    let exe = std::env::current_exe().ok()?;
    read_from(exe.parent()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "qz-shell-guide-test-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            assert!(std::fs::create_dir_all(&dir).is_ok());
            Self(dir)
        }

        fn write(&self, bytes: &[u8]) {
            assert!(std::fs::write(self.0.join(USER_GUIDE_FILE), bytes).is_ok());
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_the_guide_without_bom_and_with_plain_line_ends() {
        let dir = TempDir::new("ok");
        dir.write("\u{feff}轻舟使用说明\r\n第一行\r第二行\n".as_bytes());
        assert_eq!(
            read_from(&dir.0),
            Some(UserGuide {
                text: "轻舟使用说明\n第一行\n第二行\n".to_owned()
            })
        );
        // Without a BOM the text is kept as it is.
        dir.write("说明\n".as_bytes());
        assert_eq!(read_from(&dir.0).map(|g| g.text), Some("说明\n".to_owned()));
        // A BOM in the middle is text, not a mark.
        assert_eq!(
            normalise("a\u{feff}b".as_bytes()),
            Some("a\u{feff}b".to_owned())
        );
    }

    #[test]
    fn missing_too_large_or_not_text_is_not_found() {
        let dir = TempDir::new("bad");
        assert_eq!(read_from(&dir.0), None);
        // Exactly the limit is read; one byte more is refused.
        dir.write(&vec![b'a'; USER_GUIDE_MAX_BYTES as usize]);
        assert_eq!(
            read_from(&dir.0).map(|g| g.text.len()),
            Some(USER_GUIDE_MAX_BYTES as usize)
        );
        dir.write(&vec![b'a'; USER_GUIDE_MAX_BYTES as usize + 1]);
        assert_eq!(read_from(&dir.0), None);
        // Not valid UTF-8.
        dir.write(&[0xFF, 0xFE, b'a', 0x00]);
        assert_eq!(read_from(&dir.0), None);
        // A directory with the guide's name is not the guide.
        let other = TempDir::new("dir");
        assert!(std::fs::create_dir_all(other.0.join(USER_GUIDE_FILE)).is_ok());
        assert_eq!(read_from(&other.0), None);
    }

    #[test]
    fn the_file_name_is_the_installed_one() {
        assert_eq!(USER_GUIDE_FILE, "使用说明.txt");
        assert_eq!(USER_GUIDE_MAX_BYTES, 1_048_576);
    }
}
