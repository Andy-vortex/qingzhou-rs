//! Backups on the shell's side: saving an exported backup to the Downloads folder
//! (`qz_save_backup`) and reading one the user picks (`qz_pick_backup`).
//!
//! A backup holds the lines' secrets. Its bytes and text never go into the shell's log or any
//! error message (errors name what went wrong, never the content); the shell's own buffers are
//! wiped when dropped ([`Zeroizing`]); a file that could not be written completely is removed.
//! Copies outside the shell's control are not wiped: the webview's, and the JSON text Tauri
//! builds to hand the picked text to the page.

use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use qz_proto::limits::{MAX_DIAGNOSTICS_CHUNK_BYTES, MAX_IMPORT_TEXT_BYTES};
use qz_proto::{BACKUP_FILE_EXTENSION, DiagnosticsExport, Request, Response, Validate};
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::downloads;
use crate::service::{RequestError, ShellErrorCode};
use crate::text;

/// Payload of `qz_save_backup`: the name the file was saved under (in the Downloads folder;
/// the folder is not reported). `qz_reveal_download` shows it in File Explorer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedBackup {
    pub file_name: String,
}

/// Payload of `qz_pick_backup`: the file's name (no folder) and its text, BOM removed.
#[derive(Serialize)]
pub struct PickedBackup {
    pub name: String,
    #[serde(serialize_with = "secret_text")]
    pub text: Zeroizing<String>,
}

/// Shows the length only: the text holds secrets.
impl std::fmt::Debug for PickedBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PickedBackup")
            .field("name", &self.name)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

fn secret_text<S: Serializer>(text: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(text)
}

fn transfer_failed() -> RequestError {
    RequestError::shell_with(ShellErrorCode::TransferFailed, text::BACKUP_TRANSFER_FAILED)
}

/// Whether `file` may be saved as a backup: a valid export description, a backup file name
/// the Downloads folder accepts, and at most the size of a backup.
pub fn is_saveable(file: &DiagnosticsExport) -> bool {
    file.validate().is_ok()
        && downloads::is_acceptable_name_with(&file.file_name, BACKUP_FILE_EXTENSION)
        && file.size_bytes <= MAX_IMPORT_TEXT_BYTES as u64
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Reads `file` in chunks with `request` (`read_diagnostics_chunk`, as for a diagnostics
/// package) and checks every chunk's place, the size and the SHA-256. Failures of `request`
/// are passed on; anything that does not fit is `transfer_failed`.
pub async fn fetch<F, Fut>(
    file: &DiagnosticsExport,
    mut request: F,
) -> Result<Zeroizing<Vec<u8>>, RequestError>
where
    F: FnMut(Request) -> Fut,
    Fut: Future<Output = Result<Response, RequestError>>,
{
    let size = usize::try_from(file.size_bytes).map_err(|_| transfer_failed())?;
    // Room for the whole file up front: growing the buffer would leave unwiped copies.
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    loop {
        let offset = out.len();
        let remaining = size - offset;
        let max_len = remaining.clamp(1, MAX_DIAGNOSTICS_CHUNK_BYTES);
        let response = request(Request::ReadDiagnosticsChunk {
            export_id: file.export_id.clone(),
            offset: offset as u64,
            max_len: u32::try_from(max_len).map_err(|_| transfer_failed())?,
        })
        .await?;
        let Response::DiagnosticsChunk { mut chunk } = response else {
            return Err(transfer_failed());
        };
        let decoded = chunk.decode_data().map(Zeroizing::new);
        chunk.data.zeroize();
        let data = decoded.map_err(|_| transfer_failed())?;
        if chunk.export_id != file.export_id
            || chunk.offset != offset as u64
            || data.len() > remaining
        {
            return Err(transfer_failed());
        }
        out.extend_from_slice(&data);
        if chunk.eof {
            break;
        }
        if data.is_empty() {
            // Not at the end and nothing new: it would never finish.
            return Err(transfer_failed());
        }
    }
    if out.len() != size || sha256_hex(&out) != file.sha256 {
        return Err(transfer_failed());
    }
    Ok(out)
}

/// Writes `bytes` to a new file in `folder` named `name` (or `name-2`, … when taken), never
/// over an existing file. A file that could not be written completely is removed again.
pub fn write_new(folder: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, ()> {
    // A name taken between looking and creating is skipped; a few tries are plenty.
    for _ in 0..8 {
        let path = downloads::free_name(folder, name, Path::exists).ok_or(())?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path);
        let mut file = match file {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                log::warn!("saving a backup failed: {}", e.kind());
                return Err(());
            }
        };
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        return match written {
            Ok(()) => Ok(path),
            Err(e) => {
                log::warn!("saving a backup failed: {}", e.kind());
                let _ = std::fs::remove_file(&path);
                Err(())
            }
        };
    }
    Err(())
}

/// Reads a backup file the user chose: at most [`MAX_IMPORT_TEXT_BYTES`] (the protocol's limit
/// for backup text), UTF-8, without a leading BOM.
pub fn read_backup(path: &Path) -> Result<PickedBackup, RequestError> {
    let unreadable =
        || RequestError::shell_with(ShellErrorCode::Unreadable, text::BACKUP_UNREADABLE);
    let too_large = || RequestError::shell_with(ShellErrorCode::TooLarge, text::BACKUP_TOO_LARGE);
    let not_text = || RequestError::shell_with(ShellErrorCode::NotText, text::BACKUP_NOT_TEXT);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(unreadable)?
        .to_owned();
    let file = std::fs::File::open(path).map_err(|_| unreadable())?;
    let metadata = file.metadata().map_err(|_| unreadable())?;
    if !metadata.is_file() {
        return Err(unreadable());
    }
    let limit = MAX_IMPORT_TEXT_BYTES as u64;
    if metadata.len() > limit {
        return Err(too_large());
    }
    let expected = usize::try_from(metadata.len()).map_err(|_| too_large())?;
    // One byte more than expected, so reading to the end needs no bigger buffer.
    let mut bytes = Zeroizing::new(Vec::with_capacity(expected + 1));
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| not_text())?;
    if text.contains('\0') {
        return Err(not_text());
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut owned = Zeroizing::new(String::with_capacity(text.len()));
    owned.push_str(text);
    Ok(PickedBackup { name, text: owned })
}

/// Shows the open-file dialog for backups and reads the chosen file. `Ok(None)` when the user
/// cancelled.
#[cfg(windows)]
pub fn pick(owner: isize) -> Result<Option<PickedBackup>, RequestError> {
    let filters = [
        (text::PICK_BACKUP_FILTER, "*.qzbackup;*.json"),
        (text::PICK_ALL_FILES, "*.*"),
    ];
    let chosen =
        crate::pick_program::dialog::open_file(owner, text::PICK_BACKUP_TITLE, &filters, None)
            .map_err(|()| RequestError::shell(ShellErrorCode::InvalidRequest))?;
    match chosen {
        None => Ok(None),
        Some(path) => read_backup(Path::new(&path)).map(Some),
    }
}

#[cfg(not(windows))]
pub fn pick(_owner: isize) -> Result<Option<PickedBackup>, RequestError> {
    Err(RequestError::shell(ShellErrorCode::InvalidRequest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qz_proto::{DiagnosticsChunk, ExportId};
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "qz-shell-backup-test-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            assert!(std::fs::create_dir_all(&dir).is_ok());
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const NAME: &str = "轻舟备份-20261216-102105.qzbackup";
    const SECRET: &str = "trojan-password-should-not-leak";

    fn export(bytes: &[u8]) -> DiagnosticsExport {
        DiagnosticsExport {
            export_id: ExportId::new("backup-1").unwrap_or_else(|_| unreachable!()),
            file_name: NAME.to_owned(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        }
    }

    /// A fake service answering `read_diagnostics_chunk` from `content`, `chunk` bytes at a
    /// time; `tamper` may change each answer.
    fn serve(
        content: Vec<u8>,
        chunk: usize,
        tamper: impl Fn(&mut DiagnosticsChunk) + Send + Sync + 'static,
    ) -> impl FnMut(Request) -> std::future::Ready<Result<Response, RequestError>> {
        let asked = Mutex::new(0usize);
        move |request| {
            *asked.lock().unwrap_or_else(|p| p.into_inner()) += 1;
            let Request::ReadDiagnosticsChunk {
                export_id,
                offset,
                max_len,
            } = request
            else {
                return std::future::ready(Err(RequestError::shell(
                    ShellErrorCode::InvalidRequest,
                )));
            };
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(content.len());
            let end = (start + chunk.min(max_len as usize)).min(content.len());
            let part = content.get(start..end).unwrap_or_default();
            let mut answer =
                DiagnosticsChunk::from_bytes(export_id, offset, part, end == content.len())
                    .unwrap_or_else(|_| unreachable!());
            tamper(&mut answer);
            std::future::ready(Ok(Response::DiagnosticsChunk { chunk: answer }))
        }
    }

    fn content() -> Vec<u8> {
        format!("{{\"format\":\"qingzhou-backup\",\"secret\":\"{SECRET}\"}}")
            .repeat(50)
            .into_bytes()
    }

    #[tokio::test]
    async fn a_backup_is_fetched_in_chunks_and_checked() {
        let bytes = content();
        let got = fetch(&export(&bytes), serve(bytes.clone(), 100, |_| {})).await;
        assert_eq!(got.as_deref().map(|v| v.as_slice()), Ok(bytes.as_slice()));
        // An empty backup is one empty final chunk.
        let got = fetch(&export(b""), serve(Vec::new(), 100, |_| {})).await;
        assert_eq!(got.map(|v| v.len()), Ok(0));
    }

    type Tamper = Box<dyn Fn(&mut DiagnosticsChunk) + Send + Sync>;

    #[tokio::test]
    async fn anything_that_does_not_fit_is_a_transfer_failure_without_the_content() {
        let bytes = content();
        let cases: Vec<(&str, Tamper)> = vec![
            (
                "other export",
                Box::new(|c| {
                    c.export_id = ExportId::new("other").unwrap_or_else(|_| unreachable!())
                }),
            ),
            ("wrong offset", Box::new(|c| c.offset += 1)),
            ("not base64", Box::new(|c| c.data = "***".to_owned())),
            ("early end", Box::new(|c| c.eof = true)),
            ("never ends", Box::new(|c| c.eof = false)),
        ];
        for (what, tamper) in cases {
            let got = fetch(&export(&bytes), serve(bytes.clone(), 100, tamper)).await;
            let Err(error) = got else {
                panic!("{what}: accepted");
            };
            assert_eq!(error, transfer_failed(), "{what}");
            let shown = serde_json::to_string(&error).unwrap_or_default();
            assert!(!shown.contains(SECRET), "{what}: {shown}");
        }
        // A wrong checksum.
        let mut wrong = export(&bytes);
        wrong.sha256 = "0".repeat(64);
        let got = fetch(&wrong, serve(bytes.clone(), 100, |_| {})).await;
        assert_eq!(got.err(), Some(transfer_failed()));
        // Failures of the link pass through unchanged.
        let got = fetch(&export(&bytes), |_| {
            std::future::ready(Err(RequestError::shell(ShellErrorCode::Timeout)))
        })
        .await;
        assert_eq!(
            got.err(),
            Some(RequestError::shell(ShellErrorCode::Timeout))
        );
    }

    #[test]
    fn only_backup_names_and_sizes_are_saved() {
        assert!(is_saveable(&export(b"x")));
        for name in [
            "x.zip",
            "x.qzbackup.exe",
            "..\\x.qzbackup",
            "dir/x.qzbackup",
            "nul.qzbackup",
            "bad name.qzbackup",
            ".qzbackup",
            "a:b.qzbackup",
        ] {
            let mut file = export(b"x");
            file.file_name = name.to_owned();
            assert!(!is_saveable(&file), "{name}");
        }
        let mut big = export(b"x");
        big.size_bytes = MAX_IMPORT_TEXT_BYTES as u64 + 1;
        assert!(!is_saveable(&big));
    }

    #[test]
    fn saving_never_overwrites_and_numbers_the_name() {
        let dir = TempDir::new("save");
        let first = write_new(&dir.0, NAME, b"one");
        assert_eq!(first, Ok(dir.0.join(NAME)));
        let second = write_new(&dir.0, NAME, b"two");
        assert_eq!(
            second,
            Ok(dir.0.join("轻舟备份-20261216-102105-2.qzbackup"))
        );
        assert_eq!(std::fs::read(dir.0.join(NAME)).ok(), Some(b"one".to_vec()));
    }

    #[test]
    fn a_folder_that_cannot_be_written_leaves_no_file() {
        let dir = TempDir::new("missing");
        let missing = dir.0.join("no-such-folder");
        assert_eq!(write_new(&missing, NAME, b"x"), Err(()));
        assert!(!missing.join(NAME).exists());
    }

    #[test]
    fn a_picked_file_is_read_as_text_without_bom() {
        let dir = TempDir::new("pick");
        let path = dir.0.join("我的备份.qzbackup");
        let body = format!("\u{feff}{{\"secret\":\"{SECRET}\"}}\r\n");
        assert!(std::fs::write(&path, body.as_bytes()).is_ok());
        let picked = read_backup(&path);
        let Ok(picked) = picked else {
            panic!("not read");
        };
        assert_eq!(picked.name, "我的备份.qzbackup");
        assert_eq!(picked.text.as_str(), body.trim_start_matches('\u{feff}'));
        let value = serde_json::to_value(&picked).unwrap_or_default();
        assert_eq!(value["name"], "我的备份.qzbackup");
        assert!(value["text"].as_str().is_some_and(|t| t.contains(SECRET)));
        // Its Debug form, should it ever be logged, has the length only.
        assert!(!format!("{picked:?}").contains(SECRET));
    }

    #[test]
    fn unreadable_too_large_or_binary_files_get_their_sentences() {
        let dir = TempDir::new("bad");
        let missing = read_backup(&dir.0.join("gone.qzbackup"));
        assert_eq!(
            missing.err(),
            Some(RequestError::shell_with(
                ShellErrorCode::Unreadable,
                text::BACKUP_UNREADABLE
            ))
        );
        let big = dir.0.join("big.qzbackup");
        assert!(std::fs::write(&big, vec![b'a'; MAX_IMPORT_TEXT_BYTES + 1]).is_ok());
        assert_eq!(
            read_backup(&big).err(),
            Some(RequestError::shell_with(
                ShellErrorCode::TooLarge,
                text::BACKUP_TOO_LARGE
            ))
        );
        let exact = dir.0.join("exact.qzbackup");
        assert!(std::fs::write(&exact, vec![b'a'; MAX_IMPORT_TEXT_BYTES]).is_ok());
        assert!(read_backup(&exact).is_ok());
        for (file, bytes) in [
            ("binary.qzbackup", vec![0xFF, 0xFE, 0x00, 0x41]),
            ("nul.json", b"{\"a\":\"\0\"}".to_vec()),
        ] {
            let path = dir.0.join(file);
            assert!(std::fs::write(&path, bytes).is_ok());
            assert_eq!(
                read_backup(&path).err(),
                Some(RequestError::shell_with(
                    ShellErrorCode::NotText,
                    text::BACKUP_NOT_TEXT
                )),
                "{file}"
            );
        }
        // A folder is not a file.
        assert!(std::fs::create_dir_all(dir.0.join("folder.qzbackup")).is_ok());
        assert_eq!(
            read_backup(&dir.0.join("folder.qzbackup")).err(),
            Some(RequestError::shell_with(
                ShellErrorCode::Unreadable,
                text::BACKUP_UNREADABLE
            ))
        );
        assert_eq!(text::BACKUP_TOO_LARGE, "备份文件太大，不是轻舟做的备份。");
    }
}
