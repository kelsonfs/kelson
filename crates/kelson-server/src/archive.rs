//! Safe tar / tar.gz workspace archive import and deterministic export helpers.
//!
//! Used by both HTTP endpoints (`POST /workspaces/{id}/import`, `GET /workspaces/{id}/export`)
//! and CLI commands (`kelson ws import`, `kelson ws export`).

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use kelson_api_types::ArchiveImportResponse;
use kelson_core::{
    BranchName, KelsonError, Provenance, Result, SubtreeClass, VersionId, WorkspaceId,
};
use kelson_fs::{
    MAX_FILE_BYTES, WorkspaceStore, normalize_dir_path, normalize_rel_path, validate_symlink_target,
};
use std::io::{Cursor, Read, Write};
use tar::{Archive, Builder, EntryType, Header};

const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 50_000;

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

/// Byte-counting `Read` adapter enforcing `MAX_ARCHIVE_UNCOMPRESSED_BYTES` across EVERY byte
/// emitted by the tar stream (including skipped scratch entries, PAX/GNU headers, and gzip bombs).
struct CountingReader<R> {
    inner: R,
    read_bytes: u64,
    limit: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "archive exceeds max uncompressed size ({} bytes)",
                    self.limit
                ),
            ));
        }
        Ok(n)
    }
}

fn clean_archive_entry_path(raw: &str) -> Result<String> {
    if raw.contains('\0') || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(KelsonError::InvalidArgument(format!(
            "invalid archive entry path: {raw:?}"
        )));
    }
    if raw.starts_with('/') {
        return Err(KelsonError::InvalidArgument(format!(
            "absolute path rejected in archive: {raw:?}"
        )));
    }
    let trimmed = raw.strip_prefix("./").unwrap_or(raw).trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(String::new());
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(KelsonError::InvalidArgument(format!(
                "path traversal rejected in archive: {raw:?}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Imports a `.tar` or `.tar.gz` archive (auto-detected via gzip magic header) into `(ws, branch)`
/// as a single atomic workspace commit.
pub fn import_tar_bytes(
    ws_store: &WorkspaceStore,
    ws: &WorkspaceId,
    branch: &BranchName,
    bytes: &[u8],
    message: &str,
) -> Result<(ArchiveImportResponse, u64)> {
    let reader: Box<dyn Read> = if is_gzip(bytes) {
        Box::new(CountingReader {
            inner: GzDecoder::new(Cursor::new(bytes)),
            read_bytes: 0,
            limit: MAX_ARCHIVE_UNCOMPRESSED_BYTES,
        })
    } else {
        Box::new(CountingReader {
            inner: Cursor::new(bytes),
            read_bytes: 0,
            limit: MAX_ARCHIVE_UNCOMPRESSED_BYTES,
        })
    };
    let mut archive = Archive::new(reader);
    let mut tx = ws_store.begin(ws, branch, Provenance::harness(None, None))?;

    let mut total_bytes = 0u64;
    let mut entry_count = 0usize;
    let mut files_imported = 0usize;
    let mut symlinks_imported = 0usize;
    let mut dirs_imported = 0usize;
    let mut scratch_skipped = 0usize;
    let mut staged_symlinks = Vec::new();

    let entries = archive
        .entries()
        .map_err(|e| KelsonError::InvalidArgument(format!("invalid tar archive: {e}")))?;

    for entry_res in entries {
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(KelsonError::InvalidArgument(format!(
                "archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let mut entry = entry_res
            .map_err(|e| KelsonError::InvalidArgument(format!("corrupt tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| KelsonError::InvalidArgument(format!("invalid tar path: {e}")))?
            .to_string_lossy()
            .into_owned();
        let cleaned = clean_archive_entry_path(&raw_path)?;
        if cleaned.is_empty() {
            continue;
        }
        let etype = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;

        match etype {
            EntryType::Directory => {
                let norm = normalize_dir_path(&cleaned)?;
                if norm.is_empty() {
                    continue;
                }
                if tx.policy().classify(&norm) == SubtreeClass::ScratchBlock {
                    tx.record_scratch_ignored(&norm);
                    scratch_skipped += 1;
                    continue;
                }
                tx.mkdir(&norm, true)?;
                dirs_imported += 1;
            }
            EntryType::Regular | EntryType::Continuous => {
                let norm = normalize_rel_path(&cleaned)?;
                if tx.policy().classify(&norm) == SubtreeClass::ScratchBlock {
                    tx.record_scratch_ignored(&norm);
                    scratch_skipped += 1;
                    continue;
                }
                let size = entry.header().size().unwrap_or(0);
                if size > MAX_FILE_BYTES as u64 {
                    return Err(KelsonError::InvalidArgument(format!(
                        "archive file {norm} exceeds MAX_FILE_BYTES ({size} > {MAX_FILE_BYTES})"
                    )));
                }
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "archive exceeds max uncompressed size ({MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes)"
                    )));
                }
                let mut data = Vec::with_capacity(size.min(1024 * 1024) as usize);
                let mut limited = (&mut entry).take(MAX_FILE_BYTES as u64 + 1);
                limited
                    .read_to_end(&mut data)
                    .map_err(|e| KelsonError::InvalidArgument(format!("tar read error: {e}")))?;
                if data.len() > MAX_FILE_BYTES {
                    return Err(KelsonError::InvalidArgument(format!(
                        "archive file {norm} exceeds MAX_FILE_BYTES"
                    )));
                }
                let effective_mode = if mode == 0 { 0o644 } else { mode };
                tx.write_with_mode(&norm, &data, effective_mode)?;
                files_imported += 1;
            }
            EntryType::Symlink => {
                let norm = normalize_rel_path(&cleaned)?;
                if tx.policy().classify(&norm) == SubtreeClass::ScratchBlock {
                    tx.record_scratch_ignored(&norm);
                    scratch_skipped += 1;
                    continue;
                }
                let target = entry
                    .link_name()
                    .map_err(|e| KelsonError::InvalidArgument(format!("invalid symlink: {e}")))?
                    .ok_or_else(|| {
                        KelsonError::InvalidArgument(format!("symlink missing target: {norm}"))
                    })?
                    .to_string_lossy()
                    .into_owned();
                validate_symlink_target(&norm, &target)?;
                tx.write_symlink(&norm, &target)?;
                staged_symlinks.push(norm);
                symlinks_imported += 1;
            }
            EntryType::XHeader
            | EntryType::XGlobalHeader
            | EntryType::GNULongName
            | EntryType::GNULongLink => {
                continue;
            }
            other => {
                return Err(KelsonError::InvalidArgument(format!(
                    "unsupported tar entry type ({other:?}) for path {cleaned}"
                )));
            }
        }
    }

    // Verify no chained symlink resolves outside the workspace root (or loops maliciously).
    for link_path in &staged_symlinks {
        match tx.working_tree().resolve_path(link_path, true, false) {
            Ok(_) | Err(kelson_fs::FsResolveError::NotFound(_)) => {}
            Err(kelson_fs::FsResolveError::Invalid(msg)) => {
                return Err(KelsonError::InvalidArgument(format!(
                    "unsafe symlink chain at {link_path}: {msg}"
                )));
            }
            Err(_) => {}
        }
    }

    let (commit, generation) = tx.commit_with_generation(message)?;

    Ok((
        ArchiveImportResponse {
            workspace_id: ws.0.clone(),
            branch: branch.0.clone(),
            version: commit.id.0,
            generation,
            files_imported,
            symlinks_imported,
            dirs_imported,
            scratch_skipped,
        },
        generation,
    ))
}

const MAX_EXPORT_BYTES: u64 = MAX_ARCHIVE_UNCOMPRESSED_BYTES;
const EXPORT_LIMIT_ERR_MARKER: &str = "export exceeds maximum archive size";

/// Bounded `Write` adapter preventing unbounded RAM allocation during archive export.
struct LimitedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
}

impl<W> LimitedWriter<W> {
    fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            written: 0,
            limit,
        }
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{EXPORT_LIMIT_ERR_MARKER} ({} bytes)", self.limit),
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn map_export_io_error(context: &str, err: std::io::Error) -> KelsonError {
    let msg = err.to_string();
    if msg.contains(EXPORT_LIMIT_ERR_MARKER) {
        KelsonError::InvalidArgument(msg)
    } else {
        KelsonError::Storage(format!("{context}: {msg}"))
    }
}

fn write_tree_to_tar<W: Write>(
    ws_store: &WorkspaceStore,
    tree: &kelson_fs::FileTree,
    writer: W,
) -> Result<W> {
    let mut total_exported = 0u64;
    let mut builder = Builder::new(writer);
    for dir in &tree.dirs {
        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(EntryType::Directory);
        hdr.set_mode(0o755);
        hdr.set_size(0);
        hdr.set_mtime(0);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_cksum();
        let dir_path = if dir.ends_with('/') {
            dir.clone()
        } else {
            format!("{dir}/")
        };
        builder
            .append_data(&mut hdr, dir_path, std::io::empty())
            .map_err(|e| map_export_io_error("tar dir append failed", e))?;
    }
    for (path, entry) in &tree.files {
        if let Some(ref target) = entry.symlink_target {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_mode(0o777);
            hdr.set_size(0);
            hdr.set_mtime(0);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_cksum();
            builder
                .append_link(&mut hdr, path, target)
                .map_err(|e| map_export_io_error("tar symlink append failed", e))?;
        } else {
            total_exported = total_exported.saturating_add(entry.size);
            if total_exported > MAX_EXPORT_BYTES {
                return Err(KelsonError::InvalidArgument(format!(
                    "{EXPORT_LIMIT_ERR_MARKER} ({MAX_EXPORT_BYTES} bytes)"
                )));
            }
            let bytes = ws_store.cas().get_bytes(&entry.blob_hash)?;
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_mode(entry.mode & 0o777);
            hdr.set_size(bytes.len() as u64);
            hdr.set_mtime(0);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, path, Cursor::new(bytes))
                .map_err(|e| map_export_io_error("tar file append failed", e))?;
        }
    }
    builder
        .into_inner()
        .map_err(|e| map_export_io_error("tar finish failed", e))
}

/// Exports a workspace version deterministically as `.tar` or `.tar.gz` in a single bounded pass
/// without holding both uncompressed tar and gzip buffers in memory simultaneously.
pub fn export_tar_bytes(
    ws_store: &WorkspaceStore,
    ws: &WorkspaceId,
    ver: &VersionId,
    gzip: bool,
) -> Result<Vec<u8>> {
    let tree = ws_store.load_tree_at(ws, ver)?;
    if gzip {
        let compressed_sink = LimitedWriter::new(Vec::new(), MAX_EXPORT_BYTES);
        let gz = GzEncoder::new(compressed_sink, Compression::default());
        let limited_tar_stream = LimitedWriter::new(gz, MAX_EXPORT_BYTES);
        let limited_tar_stream = write_tree_to_tar(ws_store, &tree, limited_tar_stream)?;
        let gz = limited_tar_stream.into_inner();
        let compressed_sink = gz
            .finish()
            .map_err(|e| map_export_io_error("gzip finish failed", e))?;
        Ok(compressed_sink.into_inner())
    } else {
        let raw_sink = LimitedWriter::new(Vec::new(), MAX_EXPORT_BYTES);
        let raw_sink = write_tree_to_tar(ws_store, &tree, raw_sink)?;
        Ok(raw_sink.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kelson_core::InMemoryObjectStore;
    use kelson_fs::subtree_policy_from_prefixes;
    use std::sync::Arc;

    #[test]
    fn import_tar_respects_per_workspace_subtree_policy() {
        let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
        let init = ws_store
            .create_workspace(Some(WorkspaceId::new("ws-tar-policy")))
            .unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Set a custom per-workspace policy where `custom_cache/` is scratch, while `target/` is NOT.
        let custom_policy = subtree_policy_from_prefixes(&["custom_cache/".to_string()]).unwrap();
        ws_store.set_subtree_policy(&ws, &custom_policy).unwrap();

        let mut tar_bytes = Vec::new();
        {
            let mut b = Builder::new(&mut tar_bytes);
            for (path, data) in [
                ("src/app.txt", b"keep-src".as_slice()),
                ("target/artifact.txt", b"keep-target-now".as_slice()),
                ("custom_cache/tmp.bin", b"skip-scratch".as_slice()),
            ] {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Regular);
                hdr.set_mode(0o644);
                hdr.set_size(data.len() as u64);
                hdr.set_cksum();
                b.append_data(&mut hdr, path, Cursor::new(data)).unwrap();
            }
            b.finish().unwrap();
        }

        let (resp, _) = import_tar_bytes(&ws_store, &ws, &main, &tar_bytes, "import").unwrap();
        assert_eq!(resp.files_imported, 2);
        assert_eq!(resp.scratch_skipped, 1);

        let head = ws_store.head(&ws, &main).unwrap();
        assert_eq!(
            ws_store
                .read_text(&ws, &head, "target/artifact.txt")
                .unwrap(),
            "keep-target-now"
        );
        assert!(
            ws_store
                .read_text(&ws, &head, "custom_cache/tmp.bin")
                .is_err()
        );

        // Single-pass gzip export round-trips cleanly.
        let gz = export_tar_bytes(&ws_store, &ws, &head, true).unwrap();
        assert!(is_gzip(&gz));
        let mut dec = GzDecoder::new(Cursor::new(&gz));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert!(!out.is_empty());
    }

    #[test]
    fn limited_writer_rejects_overflow_before_allocation() {
        let mut lw = LimitedWriter::new(Vec::new(), 16);
        assert!(lw.write_all(b"0123456789").is_ok());
        let err = lw.write_all(b"0123456789").unwrap_err();
        assert!(err.to_string().contains(EXPORT_LIMIT_ERR_MARKER));
    }
}
