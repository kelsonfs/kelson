use ext4_view::{Ext4, Ext4Read, PathBuf as Ext4PathBuf};
use kelson_core::{CasStore, KelsonError, Result, SubtreeClass, SubtreePolicy, VersionId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ext4_chunk_reader::{
    MAX_EXT4_SYMLINK_BYTES, ValidatedExt4, ZeroVmKind, read_file_from_ext4_instance,
    resolve_path_in_ext4_instance,
};
use crate::ext4_fast_diff::{Ext4FileWalkGuard, Ext4Layout, FileRawExt4Reader};
use crate::store::WorkspaceTx;
use crate::tree::{FileTree, normalize_rel_path, normalize_rel_path_for_resolve};

/// Feature exclusions for `synthesize_ext4` ensuring `ext4-view 1.0.0` compatibility on modern
/// e2fsprogs 1.47+ builds.
const SYNTH_EXT4_FEATURES: &str =
    "^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold";

/// Feature exclusions for `synthesize_ext4_fixed_size` (journal disabled + `ext4-view 1.0.0`
/// compatibility).
const SYNTH_FIXED_EXT4_FEATURES: &str =
    "^has_journal,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold";

/// Locates `mke2fs` / `e2fsck` / `debugfs` with env override, standard Linux paths,
/// Homebrew keg-only macOS paths, `PATH`, and Android SDK fallback.
pub fn locate_tool(name: &str) -> Result<PathBuf> {
    let env_key = match name {
        "mke2fs" => Some("KELSON_MKE2FS"),
        "e2fsck" => Some("KELSON_E2FSCK"),
        "debugfs" => Some("KELSON_DEBUGFS"),
        _ => None,
    };
    if let Some(key) = env_key
        && let Ok(val) = std::env::var(key)
        && !val.trim().is_empty()
    {
        let p = PathBuf::from(val);
        if is_executable_file(&p) {
            return Ok(p);
        }
    }
    let candidates = [
        PathBuf::from(format!("/sbin/{name}")),
        PathBuf::from(format!("/usr/sbin/{name}")),
        PathBuf::from(format!("/opt/homebrew/opt/e2fsprogs/sbin/{name}")),
        PathBuf::from(format!("/usr/local/opt/e2fsprogs/sbin/{name}")),
        PathBuf::from(format!("/opt/local/sbin/{name}")),
    ];
    for c in candidates {
        if is_executable_file(&c) {
            return Ok(c);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    let android_fallback = PathBuf::from(format!("/opt/android-sdk/platform-tools/{name}"));
    if is_executable_file(&android_fallback) {
        return Ok(android_fallback);
    }
    Err(KelsonError::ExternalTool(format!(
        "{name} not found (only needed for ext4 export / firecracker-ublk). Install via `brew install e2fsprogs` (macOS) or `sudo apt-get install e2fsprogs` (Debian/Ubuntu)."
    )))
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|md| {
        if !md.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            (md.permissions().mode() & 0o111) != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    })
}

/// Derives a deterministic v4-formatted UUID/FSID from the workspace tree hash so identical
/// trees synthesize identical ext4 identities (deterministic ext4 filesystem identity).
pub fn deterministic_uuid_from_hash(tree_hash: &VersionId) -> String {
    let digest = blake3::hash(format!("kelson-ext4-uuid-v1:{}", tree_hash.as_str()).as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest.as_bytes()[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub const DEFAULT_EXT4_ROOT_UID: u32 = 1000;
pub const DEFAULT_EXT4_ROOT_GID: u32 = 1000;

/// Pure resolver for the `(uid, gid)` owner used for `mke2fs -E root_owner=<uid>:<gid>`,
/// staged inodes, and Firecracker guest execution.
///
/// Precedence:
/// - `exec_uid` + `exec_gid` -> `(uid, gid)`
/// - `exec_uid` only -> `(uid, uid)`
/// - `exec_gid` only + `allow_root` -> `(0, gid)`, otherwise `(1000, gid)`
/// - neither + `allow_root` (`1`/`true`/`yes`/`on`) -> `(0, 0)`
/// - default -> `(1000, 1000)`
pub fn resolve_ext4_root_owner_values(
    exec_uid: Option<&str>,
    exec_gid: Option<&str>,
    allow_root: Option<&str>,
) -> (u32, u32) {
    let explicit_uid = exec_uid.and_then(|s| s.trim().parse::<u32>().ok());
    let explicit_gid = exec_gid.and_then(|s| s.trim().parse::<u32>().ok());
    let allow_root_flag = allow_root.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });
    match (explicit_uid, explicit_gid, allow_root_flag) {
        (Some(uid), Some(gid), _) => (uid, gid),
        (Some(uid), None, _) => (uid, uid),
        (None, Some(gid), true) => (0, gid),
        (None, Some(gid), false) => (DEFAULT_EXT4_ROOT_UID, gid),
        (None, None, true) => (0, 0),
        (None, None, false) => (DEFAULT_EXT4_ROOT_UID, DEFAULT_EXT4_ROOT_GID),
    }
}

/// Returns the `(uid, gid)` owner used for `mke2fs -E root_owner=<uid>:<gid>` and staged inodes.
///
/// Defaults to `1000:1000` (matching non-root Firecracker guest execution), honoring explicit
/// `KELSON_FC_EXEC_UID`/`KELSON_FC_EXEC_GID` overrides or `KELSON_FC_ALLOW_ROOT_EXEC=1|true|yes|on`
/// (`0:0`).
pub fn configured_ext4_root_owner() -> (u32, u32) {
    let uid_env = std::env::var("KELSON_FC_EXEC_UID").ok();
    let gid_env = std::env::var("KELSON_FC_EXEC_GID").ok();
    let allow_root = std::env::var("KELSON_FC_ALLOW_ROOT_EXEC").ok();
    resolve_ext4_root_owner_values(
        uid_env.as_deref(),
        gid_env.as_deref(),
        allow_root.as_deref(),
    )
}

#[cfg(unix)]
fn is_effective_root() -> bool {
    // SAFETY: geteuid() has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Recursively applies `lchown(path, uid, gid)` to `root` and all descendants without following
/// symlinks when running as host root (`geteuid() == 0`) and targeting a non-`0:0` owner.
#[cfg(unix)]
pub fn lchown_tree_if_root(root: &Path, uid: u32, gid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !is_effective_root() || (uid == 0 && gid == 0) {
        return;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::lchown(c_path.as_ptr(), uid, gid);
            }
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if let Ok(c_path) = CString::new(p.as_os_str().as_bytes()) {
                unsafe {
                    let _ = libc::lchown(c_path.as_ptr(), uid, gid);
                }
            }
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                stack.push(p);
            }
        }
    }
}

/// No-op stub on non-Unix platforms.
#[cfg(not(unix))]
pub fn lchown_tree_if_root(_root: &Path, _uid: u32, _gid: u32) {}

fn stage_tree_to_dir(
    cas: &CasStore,
    tree: &FileTree,
    tmp_dir: &Path,
) -> Result<(usize, Vec<(String, u32)>)> {
    tree.validate_structure()?;
    for dir in &tree.dirs {
        let norm = normalize_rel_path(dir)?;
        if norm != *dir {
            return Err(KelsonError::InvalidArgument(format!(
                "corrupt tree: non-canonical directory key {dir:?}"
            )));
        }
        if tree.has_file_or_symlink(&norm) {
            return Err(KelsonError::InvalidArgument(format!(
                "corrupt tree: path {norm} is both directory and file/symlink"
            )));
        }
        fs::create_dir_all(tmp_dir.join(&norm))?;
    }
    let mut files_materialized = 0usize;
    let mut mode_fixups: Vec<(String, u32)> = Vec::new();
    #[cfg(unix)]
    let running_as_root = is_effective_root();

    for (rel, entry) in &tree.files {
        let norm = normalize_rel_path(rel)?;
        if norm != *rel || entry.path != *rel {
            return Err(KelsonError::InvalidArgument(format!(
                "corrupt tree: non-canonical or mismatched file entry key {rel:?} (entry.path {:?})",
                entry.path
            )));
        }
        let dest = tmp_dir.join(&norm);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(ref target) = entry.symlink_target {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(target, &dest)?;
            }
            #[cfg(not(unix))]
            {
                let _ = target;
                return Err(KelsonError::InvalidArgument(
                    "symlinks are not supported in ext4 staging on this platform".to_string(),
                ));
            }
        } else {
            let bytes = cas.get_bytes(&entry.blob_hash)?;
            fs::write(&dest, &bytes)?;
            #[cfg(unix)]
            {
                let exact_mode = entry.mode & 0o777;
                if running_as_root || (exact_mode & 0o400) != 0 {
                    fs::set_permissions(&dest, fs::Permissions::from_mode(exact_mode))?;
                } else {
                    // Non-root `mke2fs -d` requires owner-read (0400) to copy file contents;
                    // record exact mode for post-mke2fs `debugfs -w` restoration.
                    fs::set_permissions(&dest, fs::Permissions::from_mode(exact_mode | 0o400))?;
                    mode_fixups.push((norm, exact_mode));
                }
            }
        }
        files_materialized += 1;
    }
    #[cfg(unix)]
    {
        let (owner_uid, owner_gid) = configured_ext4_root_owner();
        lchown_tree_if_root(tmp_dir, owner_uid, owner_gid);
    }
    Ok((files_materialized, mode_fixups))
}

/// Restores exact inode permissions (e.g. mode `000` or `0200`) inside the ext4 image via
/// `debugfs -w` targeting raw `<inode>` numbers (avoiding path-quoting issues on special
/// filenames such as quotes/spaces), then verifies every restored mode via `ext4-view`.
/// Fails closed if `debugfs` is unavailable or any mode cannot be verified.
pub fn apply_ext4_mode_fixups(img_path: &Path, mode_fixups: &[(String, u32)]) -> Result<()> {
    if mode_fixups.is_empty() {
        return Ok(());
    }
    let debugfs = locate_tool("debugfs")?;

    // Deduplicate by latest mode per path so callers overlaying scratch entries over base files
    // never emit conflicting `debugfs` commands or fail post-fixup mode verification.
    let mut deduped: BTreeMap<&str, u32> = BTreeMap::new();
    for (rel, mode) in mode_fixups {
        let trimmed = rel.trim_start_matches('/');
        if trimmed.is_empty() {
            return Err(KelsonError::InvalidArgument(
                "debugfs mode fixup: empty path is not allowed".to_string(),
            ));
        }
        deduped.insert(trimmed, *mode & 0o777);
    }

    let mut raw_reader = FileRawExt4Reader::open(img_path)?;
    let layout = Ext4Layout::read(&mut raw_reader)?;

    let mut script = String::new();
    for (&rel, &mode) in &deduped {
        let ino = layout
            .lookup_path_inode(&mut raw_reader, rel)?
            .ok_or_else(|| {
                KelsonError::Storage(format!(
                    "debugfs mode fixup: failed to resolve ext4 inode for {rel:?}"
                ))
            })?;
        // Regular file type S_IFREG (0100000) | permission bits (0..=0777).
        let inode_mode = 0o100_000u32 | mode;
        script.push_str(&format!("set_inode_field <{ino}> mode 0{inode_mode:o}\n"));
    }
    drop(raw_reader);

    let script_file = tempfile::NamedTempFile::new()?;
    fs::write(script_file.path(), script.as_bytes())?;
    let output = Command::new(&debugfs)
        .env("E2FSPROGS_FAKE_TIME", "1700000000")
        .args([
            "-w",
            "-f",
            &script_file.path().to_string_lossy(),
            "--",
            &img_path.to_string_lossy(),
        ])
        .output()?;
    if !output.status.success() {
        return Err(KelsonError::ExternalTool(format!(
            "debugfs mode fixup failed ({}): {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    // `debugfs -w -f` can exit 0 even when individual commands fail; verify every restored mode
    // directly against the written image via `ext4-view`.
    let fs = ValidatedExt4::load_from_path(img_path)?;
    for (&rel, &expected) in &deduped {
        let md = fs.symlink_metadata(rel)?;
        let actual = u32::from(md.mode()) & 0o777;
        if actual != expected {
            return Err(KelsonError::ExternalTool(format!(
                "debugfs mode fixup verification failed for {rel:?}: expected 0{expected:03o}, got 0{actual:03o}"
            )));
        }
    }

    tracing::debug!(
        count = deduped.len(),
        image = %img_path.display(),
        "restored and verified exact ext4 inode modes via debugfs"
    );
    Ok(())
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn temp_sibling_ext4(out_img_path: &Path) -> PathBuf {
    let fname = out_img_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image.ext4".to_string());
    let tmp_name = format!(".{fname}.{}.tmp.ext4", uuid::Uuid::now_v7().simple());
    match out_img_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ext4ExportReport {
    pub image_path: String,
    pub uuid: String,
    pub image_bytes: u64,
    pub files_materialized: usize,
    pub fsck_passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarFileEntry {
    pub path: String,
    pub size: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub is_dir: bool,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarFileIndex {
    pub uuid: String,
    pub label: String,
    pub entries: BTreeMap<String, SidecarFileEntry>,
}

/// Materializes `FileTree` into a clean deterministic ext4 image via `mke2fs -d`,
/// with deterministic UUID, hash_seed, root_owner, `E2FSPROGS_FAKE_TIME=1700000000`,
/// atomic temp-file rename, and strict `e2fsck -fn` validation.
pub fn synthesize_ext4(
    cas: &CasStore,
    tree: &FileTree,
    out_img_path: impl AsRef<Path>,
) -> Result<Ext4ExportReport> {
    let out_img_path = out_img_path.as_ref();
    ensure_parent_dir(out_img_path)?;

    let tmp_dir = tempfile::tempdir()?;
    let (files_materialized, mode_fixups) = stage_tree_to_dir(cas, tree, tmp_dir.path())?;

    let uuid = deterministic_uuid_from_hash(&tree.root_hash());
    let rounded_file_bytes = tree.files.values().fold(0u64, |acc, e| {
        acc.saturating_add(e.size.div_ceil(4096).saturating_mul(4096))
    });
    let total_entries = (tree.files.len() as u64)
        .saturating_add(tree.dirs.len() as u64)
        .saturating_add(64);
    let min_inodes = total_entries.max(512);
    let min_bytes: u64 = 4 * 1024 * 1024;
    let inode_table_bytes = min_inodes.saturating_mul(512);
    let dir_overhead = (tree.dirs.len() as u64).saturating_mul(4096);
    let image_bytes = rounded_file_bytes
        .saturating_mul(2)
        .saturating_add(2 * 1024 * 1024)
        .saturating_add(inode_table_bytes)
        .saturating_add(dir_overhead)
        .max(min_bytes)
        .div_ceil(4096)
        .saturating_mul(4096);
    let size_arg = format!("{}K", image_bytes / 1024);
    let inode_arg = min_inodes.to_string();
    let (owner_uid, owner_gid) = configured_ext4_root_owner();
    let ext_opts = format!(
        "lazy_itable_init=0,lazy_journal_init=0,nodiscard,root_owner={owner_uid}:{owner_gid},hash_seed={uuid}"
    );

    let tmp_img = temp_sibling_ext4(out_img_path);
    let res = (|| -> Result<u64> {
        let mke2fs = locate_tool("mke2fs")?;
        let output = Command::new(&mke2fs)
            .env("E2FSPROGS_FAKE_TIME", "1700000000")
            .args([
                "-t",
                "ext4",
                "-O",
                SYNTH_EXT4_FEATURES,
                "-E",
                &ext_opts,
                "-N",
                &inode_arg,
                "-d",
                &tmp_dir.path().to_string_lossy(),
                "-U",
                &uuid,
                "-L",
                "workspace",
                "-b",
                "4096",
                "-F",
                "--",
                &tmp_img.to_string_lossy(),
                &size_arg,
            ])
            .output()?;

        if !output.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "mke2fs failed ({}): {}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        apply_ext4_mode_fixups(&tmp_img, &mode_fixups)?;
        verify_ext4_fsck(&tmp_img)?;
        let actual_size = fs::metadata(&tmp_img)?.len();
        fs::rename(&tmp_img, out_img_path)?;
        Ok(actual_size)
    })();
    match res {
        Ok(actual_size) => {
            tracing::debug!(
                image = %out_img_path.display(),
                uuid = %uuid,
                files_materialized,
                image_bytes = actual_size,
                "synthesized ext4 image"
            );
            Ok(Ext4ExportReport {
                image_path: out_img_path.to_string_lossy().into_owned(),
                uuid,
                image_bytes: actual_size,
                files_materialized,
                fsck_passed: true,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_img);
            Err(e)
        }
    }
}

/// Validates an ext4 image strictly read-only (`e2fsck -fn`).
pub fn verify_ext4_fsck(img_path: impl AsRef<Path>) -> Result<()> {
    let e2fsck = locate_tool("e2fsck")?;
    let output = Command::new(&e2fsck)
        .args(["-fn", "--", &img_path.as_ref().to_string_lossy()])
        .output()?;
    if !output.status.success() {
        return Err(KelsonError::ExternalTool(format!(
            "e2fsck failed ({}): {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

/// Builds a sidecar file index directly from an ext4 image using pure-Rust `ext4-view`
/// (no mount, no root, no VM required).
pub fn build_sidecar_index(img_path: impl AsRef<Path>) -> Result<SidecarFileIndex> {
    build_sidecar_index_with_budget(img_path, MAX_SCAN_ENTRIES)
}

fn build_sidecar_index_with_budget(
    img_path: impl AsRef<Path>,
    max_entries: usize,
) -> Result<SidecarFileIndex> {
    let img_path = img_path.as_ref();
    let mut walk_guard = Ext4FileWalkGuard::open(img_path, max_entries)?;
    let fs = Ext4::load_from_path(img_path)
        .map_err(|e| KelsonError::Storage(format!("ext4-view load failed: {e}")))?;
    let root_ino = walk_guard.root_ino();

    let mut entries = BTreeMap::new();
    let root = Ext4PathBuf::new("/");
    walk_ext4_dir(
        &fs,
        &root,
        root_ino,
        0,
        MAX_SCAN_DEPTH,
        &mut walk_guard,
        &mut entries,
    )?;
    Ok(SidecarFileIndex {
        uuid: fs.uuid().to_string(),
        label: fs.label().display().to_string(),
        entries,
    })
}

fn walk_ext4_dir(
    fs: &Ext4,
    dir: &Ext4PathBuf,
    dir_ino: u32,
    depth: usize,
    max_depth: usize,
    walk_guard: &mut Ext4FileWalkGuard,
    out: &mut BTreeMap<String, SidecarFileEntry>,
) -> Result<()> {
    if depth > max_depth {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 directory nesting exceeds MAX_SCAN_DEPTH ({max_depth}) at {}",
            dir.display()
        )));
    }
    let dir_display = dir.display().to_string();
    let child_dir_inodes =
        walk_guard.prepare_dir(dir_ino, "ext4 scan", "MAX_SCAN_ENTRIES", &dir_display)?;
    let is_root = dir.as_ref() == b"/";
    let rd = fs.read_dir(dir.as_path()).map_err(|e| {
        KelsonError::Storage(format!("ext4-view read_dir({dir_display}) failed: {e}"))
    })?;
    for entry_res in rd {
        let entry = entry_res
            .map_err(|e| KelsonError::Storage(format!("ext4-view dir entry error: {e}")))?;
        let file_name = entry.file_name();
        let name_bytes: &[u8] = file_name.as_ref();
        if name_bytes == b"." || name_bytes == b".." || (is_root && name_bytes == b"lost+found") {
            continue;
        }
        let raw_path = entry.path();
        let full_display = raw_path.display().to_string();
        walk_guard.count_entry("ext4 scan", "MAX_SCAN_ENTRIES", &full_display)?;
        let md = entry.metadata().map_err(|e| {
            KelsonError::Storage(format!("ext4-view metadata({full_display}) failed: {e}"))
        })?;
        let rel = full_display.trim_start_matches('/').to_string();
        out.insert(
            rel.clone(),
            SidecarFileEntry {
                path: rel,
                size: md.len(),
                mode: md.mode(),
                uid: md.uid(),
                gid: md.gid(),
                is_dir: md.is_dir(),
                is_symlink: md.is_symlink(),
            },
        );
        if md.is_dir() {
            let child_ino =
                walk_guard.enter_child_dir(&child_dir_inodes, name_bytes, &full_display)?;
            walk_ext4_dir(
                fs,
                &raw_path,
                child_ino,
                depth + 1,
                max_depth,
                walk_guard,
                out,
            )?;
        }
    }
    Ok(())
}

fn read_resolved_file_from_ext4_instance(
    fs: &ValidatedExt4,
    norm: &str,
    resolve_path: &str,
) -> Result<Vec<u8>> {
    let (resolved, st) = resolve_path_in_ext4_instance(fs, resolve_path, true)?;
    match st.kind {
        ZeroVmKind::File => {
            read_file_from_ext4_instance(fs, &resolved, Some(crate::store::MAX_FILE_BYTES as u64))
        }
        ZeroVmKind::Dir => Err(KelsonError::InvalidArgument(format!(
            "{norm}: is a directory"
        ))),
        ZeroVmKind::Symlink => Err(KelsonError::InvalidArgument(format!(
            "{norm}: unresolved symlink"
        ))),
    }
}

/// Reads bytes from an offline ext4 image without mounting or launching a VM (size-bounded to
/// `MAX_FILE_BYTES`), enforcing guest `/workspace` symlink root containment.
pub fn read_file_from_ext4(img_path: impl AsRef<Path>, rel_path: &str) -> Result<Vec<u8>> {
    let (norm, resolve_path) = normalize_rel_path_for_resolve(rel_path)?;
    let fs = ValidatedExt4::load_from_path(img_path.as_ref())?;
    read_resolved_file_from_ext4_instance(&fs, &norm, &resolve_path)
}

/// Convenience helper allowing in-memory `Ext4` inspection in tests/tooling (size-bounded to
/// `MAX_FILE_BYTES`), enforcing guest `/workspace` symlink root containment.
pub fn read_file_from_ext4_reader(reader: Box<dyn Ext4Read>, rel_path: &str) -> Result<Vec<u8>> {
    let (norm, resolve_path) = normalize_rel_path_for_resolve(rel_path)?;
    let fs = ValidatedExt4::load_from_reader(reader)?;
    read_resolved_file_from_ext4_instance(&fs, &norm, &resolve_path)
}

/// Materializes `FileTree` into an exact `fixed_bytes`-sized no-journal ephemeral ext4 image
/// via `mke2fs -d`, atomically renaming only after `actual == fixed_bytes` and `e2fsck -fn` pass.
pub fn synthesize_ext4_fixed_size(
    cas: &CasStore,
    tree: &FileTree,
    out_img_path: impl AsRef<Path>,
    fixed_bytes: u64,
) -> Result<Ext4ExportReport> {
    if fixed_bytes == 0 || !fixed_bytes.is_multiple_of(4096) {
        return Err(KelsonError::InvalidArgument(format!(
            "fixed ext4 size must be a positive multiple of 4096, got {fixed_bytes}"
        )));
    }
    let out_img_path = out_img_path.as_ref();
    ensure_parent_dir(out_img_path)?;

    let tmp_dir = tempfile::tempdir()?;
    let (files_materialized, mode_fixups) = stage_tree_to_dir(cas, tree, tmp_dir.path())?;

    let uuid = deterministic_uuid_from_hash(&tree.root_hash());
    let size_arg = format!("{}K", fixed_bytes / 1024);
    let inodes = ((files_materialized + tree.dirs.len()) * 4)
        .max((fixed_bytes / 16_384) as usize)
        .max(8_192);
    let inodes_arg = inodes.to_string();
    let (owner_uid, owner_gid) = configured_ext4_root_owner();
    let ext_opts = format!(
        "lazy_itable_init=0,lazy_journal_init=0,nodiscard,root_owner={owner_uid}:{owner_gid},hash_seed={uuid}"
    );
    let tmp_img = temp_sibling_ext4(out_img_path);

    let res = (|| -> Result<u64> {
        let mke2fs = locate_tool("mke2fs")?;
        let output = Command::new(&mke2fs)
            .env("E2FSPROGS_FAKE_TIME", "1700000000")
            .args([
                "-t",
                "ext4",
                "-O",
                SYNTH_FIXED_EXT4_FEATURES,
                "-N",
                &inodes_arg,
                "-E",
                &ext_opts,
                "-d",
                &tmp_dir.path().to_string_lossy(),
                "-U",
                &uuid,
                "-L",
                "workspace",
                "-b",
                "4096",
                "-F",
                "--",
                &tmp_img.to_string_lossy(),
                &size_arg,
            ])
            .output()?;

        if !output.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "mke2fs failed ({}): {}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }

        let actual_size = fs::metadata(&tmp_img)?.len();
        if actual_size != fixed_bytes {
            return Err(KelsonError::ExternalTool(format!(
                "fixed ext4 size mismatch: expected {fixed_bytes}, got {actual_size}"
            )));
        }
        apply_ext4_mode_fixups(&tmp_img, &mode_fixups)?;
        verify_ext4_fsck(&tmp_img)?;
        fs::rename(&tmp_img, out_img_path)?;
        Ok(actual_size)
    })();
    match res {
        Ok(actual_size) => {
            tracing::debug!(
                image = %out_img_path.display(),
                uuid = %uuid,
                files_materialized,
                image_bytes = actual_size,
                "synthesized fixed-size ext4 image"
            );
            Ok(Ext4ExportReport {
                image_path: out_img_path.to_string_lossy().into_owned(),
                uuid,
                image_bytes: actual_size,
                files_materialized,
                fsck_passed: true,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_img);
            Err(e)
        }
    }
}

const MAX_SCAN_DEPTH: usize = 128;
pub const MAX_SCAN_ENTRIES: usize = 100_000;
pub const MAX_SCAN_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

type PendingFile = (String, VersionId, u64, u32);

struct ScanBudget {
    max_entries: usize,
    max_total_bytes: u64,
    entries: usize,
    total_bytes: u64,
    /// Maps `(dev, ino)` -> `(blob_hash, byte_len, persisted_in_cas)` so hardlinked files
    /// are read and hashed at most once while each link's logical size is still charged to
    /// `max_total_bytes` (defeating sparse-file hardlink amplification).
    #[cfg(unix)]
    inode_cache: HashMap<(u64, u64), (VersionId, u64, bool)>,
    /// Active ancestor directory `(dev, ino)` pairs to catch directory cycles immediately.
    #[cfg(unix)]
    active_dir_inodes: HashSet<(u64, u64)>,
}

impl ScanBudget {
    fn new(max_entries: usize, max_total_bytes: u64) -> Self {
        Self {
            max_entries,
            max_total_bytes,
            entries: 0,
            total_bytes: 0,
            #[cfg(unix)]
            inode_cache: HashMap::new(),
            #[cfg(unix)]
            active_dir_inodes: HashSet::new(),
        }
    }

    fn default_limits() -> Self {
        Self::new(MAX_SCAN_ENTRIES, MAX_SCAN_TOTAL_BYTES)
    }

    fn count_entry(&mut self, path: &str) -> Result<()> {
        self.entries = self.entries.saturating_add(1);
        if self.entries > self.max_entries {
            return Err(KelsonError::InvalidArgument(format!(
                "workspace scan exceeds MAX_SCAN_ENTRIES ({}) at {path}",
                self.max_entries
            )));
        }
        Ok(())
    }

    fn charge_bytes(&mut self, bytes: u64, path: &str) -> Result<()> {
        let next = self.total_bytes.saturating_add(bytes);
        if next > self.max_total_bytes {
            return Err(KelsonError::InvalidArgument(format!(
                "workspace scan exceeds MAX_SCAN_TOTAL_BYTES ({next} > {}) at {path}",
                self.max_total_bytes
            )));
        }
        self.total_bytes = next;
        Ok(())
    }
}

/// Computes exact added/modified/deleted file, symlink, and directory deltas between `base_tree`
/// and a quiescent `ext4` image using pure-Rust `ext4-view` (zero mount, zero root!).
pub fn replay_ext4_delta_to_tx(
    base_tree: &FileTree,
    ext4_img: impl AsRef<Path>,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
) -> Result<usize> {
    replay_ext4_delta_to_tx_with_budget(
        base_tree,
        ext4_img,
        policy,
        tx,
        ScanBudget::default_limits(),
    )
}

fn replay_ext4_delta_to_tx_with_budget(
    base_tree: &FileTree,
    ext4_img: impl AsRef<Path>,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
    mut budget: ScanBudget,
) -> Result<usize> {
    let img_path = ext4_img.as_ref();
    let mut walk_guard = Ext4FileWalkGuard::open(img_path, budget.max_entries)?;
    let fs = ValidatedExt4::load_from_path(img_path)?;
    let root_ino = walk_guard.root_ino();

    let mut seen_files = BTreeSet::new();
    let mut seen_dirs = BTreeSet::new();
    let mut pending_files: Vec<PendingFile> = Vec::new();
    let mut pending_symlinks = Vec::new();
    let mut pending_scratch = Vec::new();

    let root = Ext4PathBuf::new("/");

    // Stream changed/added file bytes to CAS during scan, but defer tree mutations until after
    // deletions and directory updates so file<->directory replacements succeed in either direction.
    scan_ext4_dir(
        &fs,
        &root,
        root_ino,
        0,
        base_tree,
        policy,
        tx,
        &mut budget,
        &mut walk_guard,
        &mut seen_files,
        &mut seen_dirs,
        &mut pending_files,
        &mut pending_symlinks,
        &mut pending_scratch,
    )?;

    let mut delta_count = 0usize;

    for scratch in pending_scratch {
        tx.record_scratch_ignored(&scratch);
    }

    let deleted_files: Vec<String> = base_tree
        .files
        .keys()
        .filter(|p| !seen_files.contains(*p))
        .cloned()
        .collect();
    for p in deleted_files {
        if tx.rm(&p)? {
            delta_count += 1;
        }
    }

    let mut deleted_dirs: Vec<String> = base_tree
        .dirs
        .iter()
        .filter(|d| !seen_dirs.contains(*d))
        .cloned()
        .collect();
    deleted_dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in deleted_dirs {
        if tx.rmdir_if_empty(&d) {
            delta_count += 1;
        }
    }

    for d in &seen_dirs {
        if !base_tree.dirs.contains(d) {
            tx.mkdir(d, true)?;
            delta_count += 1;
        }
    }

    for (rel, blob_hash, size, mode) in pending_files {
        tx.stage_blob_entry(&rel, blob_hash, size, mode)?;
        delta_count += 1;
    }

    delta_count += tx.stage_symlinks_batch(&pending_symlinks)?;

    Ok(delta_count)
}

#[allow(clippy::too_many_arguments)]
fn scan_ext4_dir(
    fs: &ValidatedExt4,
    dir: &Ext4PathBuf,
    dir_ino: u32,
    depth: usize,
    base_tree: &FileTree,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
    budget: &mut ScanBudget,
    walk_guard: &mut Ext4FileWalkGuard,
    seen_files: &mut BTreeSet<String>,
    seen_dirs: &mut BTreeSet<String>,
    pending_files: &mut Vec<PendingFile>,
    pending_symlinks: &mut Vec<(String, String)>,
    pending_scratch: &mut Vec<String>,
) -> Result<()> {
    if depth > MAX_SCAN_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "directory nesting exceeds MAX_SCAN_DEPTH ({MAX_SCAN_DEPTH}) at {}",
            dir.display()
        )));
    }
    let dir_display = dir.display().to_string();
    let child_dir_inodes =
        walk_guard.prepare_dir(dir_ino, "workspace scan", "MAX_SCAN_ENTRIES", &dir_display)?;
    let is_root = dir.as_ref() == b"/";
    let rd = fs.ext4().read_dir(dir.as_path()).map_err(|e| {
        KelsonError::Storage(format!("ext4-view read_dir({dir_display}) failed: {e}"))
    })?;
    for entry_res in rd {
        let entry = entry_res
            .map_err(|e| KelsonError::Storage(format!("ext4-view dir entry error: {e}")))?;
        let file_name = entry.file_name();
        let name_bytes: &[u8] = file_name.as_ref();
        if name_bytes == b"." || name_bytes == b".." || (is_root && name_bytes == b"lost+found") {
            continue;
        }
        let raw_path = entry.path();
        let full_display = raw_path.display().to_string();
        let rel_display = full_display.trim_start_matches('/').to_string();
        budget.count_entry(&rel_display)?;

        let md = fs
            .ext4()
            .symlink_metadata(raw_path.as_path())
            .map_err(|e| {
                KelsonError::Storage(format!(
                    "ext4-view symlink_metadata({full_display}) failed: {e}"
                ))
            })?;

        if policy.classify(&rel_display) == SubtreeClass::ScratchBlock {
            pending_scratch.push(rel_display);
            continue;
        }

        // Tracked `State` entries must have valid canonical UTF-8 filenames (never silently
        // mangled to U+FFFD or stripped via lossy conversion).
        let raw_utf8 = raw_path.to_str().map_err(|_| {
            KelsonError::InvalidArgument(format!(
                "non-UTF-8 ext4 filename rejected: {full_display:?}"
            ))
        })?;
        let raw_rel = raw_utf8.trim_start_matches('/');
        let rel = normalize_rel_path(raw_rel)?;
        if rel != raw_rel {
            return Err(KelsonError::InvalidArgument(format!(
                "non-canonical ext4 filename rejected: {raw_rel:?}"
            )));
        }

        if md.is_symlink() {
            if md.len() > MAX_EXT4_SYMLINK_BYTES {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 symlink {rel} exceeds maximum target length ({} > {MAX_EXT4_SYMLINK_BYTES})",
                    md.len()
                )));
            }
            let link_target_raw = fs.ext4().read_link(raw_path.as_path()).map_err(|e| {
                KelsonError::Storage(format!("ext4-view read_link({full_display}) failed: {e}"))
            })?;
            let target = link_target_raw
                .to_str()
                .map_err(|_| {
                    KelsonError::InvalidArgument(format!(
                        "non-UTF-8 symlink target rejected at {rel:?}"
                    ))
                })?
                .to_string();
            let unchanged = base_tree
                .get(&rel)
                .is_some_and(|e| e.symlink_target.as_deref() == Some(target.as_str()));
            seen_files.insert(rel.clone());
            if !unchanged {
                pending_symlinks.push((rel, target));
            }
        } else if md.is_dir() {
            let child_ino = walk_guard.enter_child_dir(&child_dir_inodes, name_bytes, &rel)?;
            seen_dirs.insert(rel);
            scan_ext4_dir(
                fs,
                &raw_path,
                child_ino,
                depth + 1,
                base_tree,
                policy,
                tx,
                budget,
                walk_guard,
                seen_files,
                seen_dirs,
                pending_files,
                pending_symlinks,
                pending_scratch,
            )?;
        } else if md.file_type().is_regular_file() {
            let max_bytes = crate::store::MAX_FILE_BYTES as u64;
            if md.len() > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    md.len()
                )));
            }
            budget.charge_bytes(md.len(), &rel)?;
            let bytes = read_file_from_ext4_instance(fs, &rel, Some(max_bytes))?;
            if bytes.len() as u64 > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "ext4 file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    bytes.len()
                )));
            }
            if bytes.len() as u64 > md.len() {
                budget.charge_bytes(bytes.len() as u64 - md.len(), &rel)?;
            }
            let mode = u32::from(md.mode()) & 0o777;
            let new_hash = VersionId::from_bytes(&bytes);
            let unchanged = base_tree.get(&rel).is_some_and(|e| {
                e.symlink_target.is_none() && e.blob_hash == new_hash && (e.mode & 0o777) == mode
            });
            seen_files.insert(rel.clone());
            if !unchanged {
                let stored_hash = tx.cas().put_bytes(&bytes)?;
                pending_files.push((rel, stored_hash, bytes.len() as u64, mode));
            }
        }
    }
    Ok(())
}

/// Computes exact added/modified/deleted file, symlink, and directory deltas between `base_tree`
/// and a mutated working directory, staging them back into `WorkspaceTx`.
pub fn replay_dir_delta_to_tx(
    base_tree: &FileTree,
    mutated_dir: impl AsRef<Path>,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
) -> Result<usize> {
    replay_dir_delta_to_tx_with_budget(
        base_tree,
        mutated_dir,
        policy,
        tx,
        ScanBudget::default_limits(),
    )
}

fn replay_dir_delta_to_tx_with_budget(
    base_tree: &FileTree,
    mutated_dir: impl AsRef<Path>,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
    mut budget: ScanBudget,
) -> Result<usize> {
    let root = mutated_dir.as_ref();
    let mut seen_files = BTreeSet::new();
    let mut seen_dirs = BTreeSet::new();
    let mut pending_files: Vec<PendingFile> = Vec::new();
    let mut pending_symlinks = Vec::new();
    let mut pending_scratch = Vec::new();

    scan_dir(
        root,
        base_tree,
        policy,
        tx,
        &mut budget,
        &mut seen_files,
        &mut seen_dirs,
        &mut pending_files,
        &mut pending_symlinks,
        &mut pending_scratch,
    )?;

    let mut delta_count = 0usize;

    for scratch in pending_scratch {
        tx.record_scratch_ignored(&scratch);
    }

    let deleted_files: Vec<String> = base_tree
        .files
        .keys()
        .filter(|p| !seen_files.contains(*p))
        .cloned()
        .collect();
    for p in deleted_files {
        if tx.rm(&p)? {
            delta_count += 1;
        }
    }

    let mut deleted_dirs: Vec<String> = base_tree
        .dirs
        .iter()
        .filter(|d| !seen_dirs.contains(*d))
        .cloned()
        .collect();
    deleted_dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in deleted_dirs {
        if tx.rmdir_if_empty(&d) {
            delta_count += 1;
        }
    }

    for d in &seen_dirs {
        if !base_tree.dirs.contains(d) {
            tx.mkdir(d, true)?;
            delta_count += 1;
        }
    }

    for (rel, blob_hash, size, mode) in pending_files {
        tx.stage_blob_entry(&rel, blob_hash, size, mode)?;
        delta_count += 1;
    }

    delta_count += tx.stage_symlinks_batch(&pending_symlinks)?;

    Ok(delta_count)
}

#[cfg(unix)]
fn clear_errno() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(unix)]
fn open_dir_fd_at(
    parent_fd: Option<std::os::fd::RawFd>,
    name: &std::ffi::OsStr,
    nofollow: bool,
) -> Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        KelsonError::InvalidArgument("path component contains interior NUL".to_string())
    })?;
    let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let raw = match parent_fd {
        Some(pfd) => unsafe { libc::openat(pfd, c_name.as_ptr(), flags) },
        None => unsafe { libc::open(c_name.as_ptr(), flags) },
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor owned exclusively here.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
fn fstat_fd(fd: std::os::fd::RawFd) -> Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(st)
}

#[cfg(unix)]
fn read_dir_entry_names(dir_fd: std::os::fd::RawFd) -> Result<Vec<std::ffi::OsString>> {
    use std::ffi::{CStr, OsString};
    use std::os::unix::ffi::OsStringExt;

    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err.into());
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }
    let _guard = DirGuard(dirp);
    unsafe { libc::rewinddir(dirp) };

    let mut names = Vec::new();
    loop {
        clear_errno();
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err.into());
            }
            break;
        }
        let d_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = d_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from_vec(bytes.to_vec()));
    }
    Ok(names)
}

#[cfg(unix)]
fn readlinkat_rel(dir_fd: std::os::fd::RawFd, c_name: &std::ffi::CStr) -> Result<String> {
    let mut cap = 4096usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe {
            libc::readlinkat(dir_fd, c_name.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return String::from_utf8(buf).map_err(|_| {
                KelsonError::InvalidArgument("symlink target is not valid UTF-8".to_string())
            });
        }
        if cap >= 65_536 {
            return Err(KelsonError::InvalidArgument(
                "symlink target exceeds maximum supported length".to_string(),
            ));
        }
        cap *= 2;
    }
}

#[cfg(unix)]
fn open_file_nofollow_at(
    dir_fd: std::os::fd::RawFd,
    c_name: &std::ffi::CStr,
    rel: &str,
) -> Result<fs::File> {
    use std::os::fd::FromRawFd;

    let raw = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(KelsonError::InvalidArgument(format!(
                "refusing to follow symlink while reading {rel}"
            )));
        }
        return Err(err.into());
    }
    // SAFETY: `raw` is a freshly opened valid file descriptor.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    Ok(fs::File::from(owned))
}

#[allow(clippy::too_many_arguments)]
fn scan_dir(
    root: &Path,
    base_tree: &FileTree,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
    budget: &mut ScanBudget,
    seen_files: &mut BTreeSet<String>,
    seen_dirs: &mut BTreeSet<String>,
    pending_files: &mut Vec<PendingFile>,
    pending_symlinks: &mut Vec<(String, String)>,
    pending_scratch: &mut Vec<String>,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;

        let root_fd = open_dir_fd_at(None, root.as_os_str(), false)?;
        let root_st = fstat_fd(root_fd.as_raw_fd())?;
        let root_ino = (root_st.st_dev as u64, root_st.st_ino as u64);
        budget.active_dir_inodes.insert(root_ino);
        let res = scan_dir_unix_fd(
            root_fd.as_raw_fd(),
            "",
            0,
            base_tree,
            policy,
            tx,
            budget,
            seen_files,
            seen_dirs,
            pending_files,
            pending_symlinks,
            pending_scratch,
        );
        budget.active_dir_inodes.remove(&root_ino);
        res
    }
    #[cfg(not(unix))]
    {
        scan_dir_fallback(
            root,
            root,
            0,
            base_tree,
            policy,
            tx,
            budget,
            seen_files,
            seen_dirs,
            pending_files,
            pending_symlinks,
            pending_scratch,
        )
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn scan_dir_unix_fd(
    dir_fd: std::os::fd::RawFd,
    rel_prefix: &str,
    depth: usize,
    base_tree: &FileTree,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
    budget: &mut ScanBudget,
    seen_files: &mut BTreeSet<String>,
    seen_dirs: &mut BTreeSet<String>,
    pending_files: &mut Vec<PendingFile>,
    pending_symlinks: &mut Vec<(String, String)>,
    pending_scratch: &mut Vec<String>,
) -> Result<()> {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    if depth > MAX_SCAN_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "directory nesting exceeds MAX_SCAN_DEPTH ({MAX_SCAN_DEPTH}) at {rel_prefix}"
        )));
    }

    let names = read_dir_entry_names(dir_fd)?;
    for name in names {
        let name_str = name.to_str().ok_or_else(|| {
            KelsonError::InvalidArgument(format!(
                "non-UTF-8 filename rejected under {rel_prefix:?}"
            ))
        })?;
        if name_str.contains('\\') || name_str.contains('/') || name_str.contains('\0') {
            return Err(KelsonError::InvalidArgument(format!(
                "filename contains forbidden separator/NUL character: {name_str:?}"
            )));
        }
        let raw_rel = if rel_prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let rel = normalize_rel_path(&raw_rel)?;
        if rel != raw_rel {
            return Err(KelsonError::InvalidArgument(format!(
                "non-canonical filename rejected: {raw_rel:?}"
            )));
        }
        budget.count_entry(&rel)?;

        let c_name = CString::new(name.as_bytes()).map_err(|_| {
            KelsonError::InvalidArgument(format!("entry name contains NUL at {rel}"))
        })?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc =
            unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(err.into());
        }

        let file_type = st.st_mode & libc::S_IFMT;
        if file_type == libc::S_IFLNK {
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                pending_scratch.push(rel);
                continue;
            }
            let target = readlinkat_rel(dir_fd, &c_name)?;
            let unchanged = base_tree
                .get(&rel)
                .is_some_and(|e| e.symlink_target.as_deref() == Some(target.as_str()));
            seen_files.insert(rel.clone());
            if !unchanged {
                pending_symlinks.push((rel, target));
            }
        } else if file_type == libc::S_IFDIR {
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                pending_scratch.push(rel);
                continue;
            }
            // Open every intermediate directory via openat(O_DIRECTORY | O_NOFOLLOW) so a racing
            // symlink swap on an intermediate directory component can never escape workspace root.
            let child_fd = open_dir_fd_at(Some(dir_fd), &name, true)?;
            let child_st = fstat_fd(child_fd.as_raw_fd())?;
            let child_ino = (child_st.st_dev as u64, child_st.st_ino as u64);
            if !budget.active_dir_inodes.insert(child_ino) {
                return Err(KelsonError::InvalidArgument(format!(
                    "directory inode cycle detected at {rel}"
                )));
            }
            seen_dirs.insert(rel.clone());
            let sub_res = scan_dir_unix_fd(
                child_fd.as_raw_fd(),
                &rel,
                depth + 1,
                base_tree,
                policy,
                tx,
                budget,
                seen_files,
                seen_dirs,
                pending_files,
                pending_symlinks,
                pending_scratch,
            );
            budget.active_dir_inodes.remove(&child_ino);
            sub_res?;
        } else if file_type == libc::S_IFREG {
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                pending_scratch.push(rel);
                continue;
            }
            // Component-safe open anchored to parent dir_fd with O_NOFOLLOW | O_NONBLOCK.
            let f = open_file_nofollow_at(dir_fd, &c_name, &rel)?;
            let md = f.metadata()?;
            if !md.is_file() {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to read non-regular file {rel}"
                )));
            }
            let max_bytes = crate::store::MAX_FILE_BYTES as u64;
            if md.len() > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    md.len()
                )));
            }
            let mode = md.permissions().mode() & 0o777;
            let ino_key = (md.dev(), md.ino());

            if let Some((cached_hash, cached_len, persisted_in_cas)) =
                budget.inode_cache.get(&ino_key).cloned()
            {
                budget.charge_bytes(cached_len, &rel)?;
                let unchanged = base_tree.get(&rel).is_some_and(|e| {
                    e.symlink_target.is_none()
                        && e.blob_hash == cached_hash
                        && (e.mode & 0o777) == mode
                });
                seen_files.insert(rel.clone());
                if !unchanged {
                    if !persisted_in_cas {
                        let cap = usize::try_from(cached_len.min(max_bytes)).unwrap_or(0);
                        let mut bytes = Vec::with_capacity(cap);
                        f.take(max_bytes + 1).read_to_end(&mut bytes)?;
                        if bytes.len() as u64 > max_bytes {
                            return Err(KelsonError::InvalidArgument(format!(
                                "file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                                bytes.len()
                            )));
                        }
                        let stored_hash = tx.cas().put_bytes(&bytes)?;
                        let actual_len = bytes.len() as u64;
                        budget
                            .inode_cache
                            .insert(ino_key, (stored_hash.clone(), actual_len, true));
                        pending_files.push((rel, stored_hash, actual_len, mode));
                    } else {
                        pending_files.push((rel, cached_hash, cached_len, mode));
                    }
                }
                continue;
            }

            budget.charge_bytes(md.len(), &rel)?;
            let cap = usize::try_from(md.len().min(max_bytes)).unwrap_or(0);
            let mut bytes = Vec::with_capacity(cap);
            f.take(max_bytes + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    bytes.len()
                )));
            }
            let actual_len = bytes.len() as u64;
            if actual_len > md.len() {
                budget.charge_bytes(actual_len - md.len(), &rel)?;
            }
            let new_hash = VersionId::from_bytes(&bytes);
            let unchanged = base_tree.get(&rel).is_some_and(|e| {
                e.symlink_target.is_none() && e.blob_hash == new_hash && (e.mode & 0o777) == mode
            });
            seen_files.insert(rel.clone());
            if !unchanged {
                let stored_hash = tx.cas().put_bytes(&bytes)?;
                budget
                    .inode_cache
                    .insert(ino_key, (stored_hash.clone(), actual_len, true));
                pending_files.push((rel, stored_hash, actual_len, mode));
            } else {
                budget
                    .inode_cache
                    .insert(ino_key, (new_hash, actual_len, false));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn scan_dir_fallback(
    root: &Path,
    dir: &Path,
    depth: usize,
    base_tree: &FileTree,
    policy: &SubtreePolicy,
    tx: &mut WorkspaceTx,
    budget: &mut ScanBudget,
    seen_files: &mut BTreeSet<String>,
    seen_dirs: &mut BTreeSet<String>,
    pending_files: &mut Vec<PendingFile>,
    pending_symlinks: &mut Vec<(String, String)>,
    pending_scratch: &mut Vec<String>,
) -> Result<()> {
    use std::io::Read;

    if depth > MAX_SCAN_DEPTH {
        return Err(KelsonError::InvalidArgument(format!(
            "directory nesting exceeds MAX_SCAN_DEPTH ({MAX_SCAN_DEPTH}) at {}",
            dir.display()
        )));
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| KelsonError::Internal(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        budget.count_entry(&rel)?;

        let ft = entry.file_type()?;
        if ft.is_symlink() {
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                pending_scratch.push(rel);
                continue;
            }
            let target = fs::read_link(&path)?
                .to_str()
                .ok_or_else(|| {
                    KelsonError::InvalidArgument(format!("symlink {rel} target is not valid UTF-8"))
                })?
                .to_string();
            let unchanged = base_tree
                .get(&rel)
                .is_some_and(|e| e.symlink_target.as_deref() == Some(target.as_str()));
            seen_files.insert(rel.clone());
            if !unchanged {
                pending_symlinks.push((rel, target));
            }
        } else if ft.is_dir() {
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                pending_scratch.push(rel);
                continue;
            }
            seen_dirs.insert(rel);
            scan_dir_fallback(
                root,
                &path,
                depth + 1,
                base_tree,
                policy,
                tx,
                budget,
                seen_files,
                seen_dirs,
                pending_files,
                pending_symlinks,
                pending_scratch,
            )?;
        } else if ft.is_file() {
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                pending_scratch.push(rel);
                continue;
            }
            let f = fs::File::open(&path)?;
            let md = f.metadata()?;
            if !md.is_file() {
                return Err(KelsonError::InvalidArgument(format!(
                    "refusing to read non-regular file {rel}"
                )));
            }
            let max_bytes = crate::store::MAX_FILE_BYTES as u64;
            if md.len() > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    md.len()
                )));
            }
            budget.charge_bytes(md.len(), &rel)?;
            let cap = usize::try_from(md.len().min(max_bytes)).unwrap_or(0);
            let mut bytes = Vec::with_capacity(cap);
            f.take(max_bytes + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > max_bytes {
                return Err(KelsonError::InvalidArgument(format!(
                    "file {rel} exceeds MAX_FILE_BYTES ({} > {max_bytes})",
                    bytes.len()
                )));
            }
            if bytes.len() as u64 > md.len() {
                budget.charge_bytes(bytes.len() as u64 - md.len(), &rel)?;
            }
            let new_hash = VersionId::from_bytes(&bytes);
            if let Some(base_entry) = base_tree.get(&rel)
                && let Some(ref base_target) = base_entry.symlink_target
                && bytes == base_target.as_bytes()
            {
                // On non-Unix hosts symlinks materialize as target-text files; preserve symlink identity.
                seen_files.insert(rel);
                continue;
            }
            let mode = match base_tree.get(&rel) {
                Some(base_entry)
                    if base_entry.symlink_target.is_none() && base_entry.blob_hash == new_hash =>
                {
                    base_entry.mode & 0o777
                }
                _ if md.permissions().readonly() => 0o444,
                _ => 0o644,
            };
            let unchanged = base_tree.get(&rel).is_some_and(|e| {
                e.symlink_target.is_none() && e.blob_hash == new_hash && (e.mode & 0o777) == mode
            });
            seen_files.insert(rel.clone());
            if !unchanged {
                let stored_hash = tx.cas().put_bytes(&bytes)?;
                pending_files.push((rel, stored_hash, bytes.len() as u64, mode));
            }
        }
    }
    Ok(())
}

/// Pinned ext4 `-O` feature set compatible with `ext4-view 1.0.0`, deterministic across
/// e2fsprogs 1.47+ builds, with journaling disabled (`^has_journal`) for zero journal write
/// amplification on CoW block volumes.
///
/// Note: e2fsprogs spells the large-directory feature `large_dir` (with underscore).
pub const THIN_EXT4_FEATURES: &str = "filetype,extents,64bit,flex_bg,sparse_super,dir_index,extra_isize,metadata_csum,^has_journal,^orphan_file,^inline_data,^ea_inode,^large_dir,^encrypt,^casefold";

/// Creates a thin-provisioned sparse ext4 volume image (e.g. 16 GiB source or 32 GiB scratch)
/// using the pinned `ext4-view 1.0.0`-compatible `mke2fs` feature set.
///
/// Unlike v1 `synthesize_ext4`, this explicitly does NOT set `E2FSPROGS_FAKE_TIME` (and strips it
/// from the child environment), preserving real file `mtime` values for incremental build tools
/// (`cargo`, `make`, `pytest`, etc.) and allowing arbitrary absolute symlinks (`.venv/bin/python`).
pub fn create_thin_ext4_from_dir(
    src_dir: Option<&Path>,
    dest_img: &Path,
    volume_size_bytes: u64,
    root_uid: u32,
    root_gid: u32,
) -> Result<()> {
    if volume_size_bytes == 0 || !volume_size_bytes.is_multiple_of(4096) {
        return Err(KelsonError::InvalidArgument(format!(
            "thin ext4 volume_size_bytes must be a positive multiple of 4096, got {volume_size_bytes}"
        )));
    }
    if let Some(dir) = src_dir
        && !dir.is_dir()
    {
        return Err(KelsonError::InvalidArgument(format!(
            "thin ext4 source directory does not exist or is not a directory: {}",
            dir.display()
        )));
    }
    ensure_parent_dir(dest_img)?;

    let mke2fs = locate_tool("mke2fs")?;
    let tmp_img = temp_sibling_ext4(dest_img);
    let ext_opts = format!(
        "lazy_itable_init=0,lazy_journal_init=0,nodiscard,root_owner={root_uid}:{root_gid}"
    );

    let res = (|| -> Result<()> {
        // Pre-allocate sparse file at exact logical capacity (0 host blocks initially).
        {
            let f = fs::File::create(&tmp_img)?;
            f.set_len(volume_size_bytes)?;
        }

        let mut cmd = Command::new(&mke2fs);
        // Preserve real file mtime values — never inherit E2FSPROGS_FAKE_TIME.
        cmd.env_remove("E2FSPROGS_FAKE_TIME");
        cmd.args([
            "-t",
            "ext4",
            "-b",
            "4096",
            "-O",
            THIN_EXT4_FEATURES,
            "-E",
            &ext_opts,
        ]);
        if let Some(dir) = src_dir {
            cmd.arg("-d").arg(dir);
        }
        cmd.arg("-F").arg("--").arg(&tmp_img);

        let output = cmd.output()?;
        if !output.status.success() {
            return Err(KelsonError::ExternalTool(format!(
                "mke2fs thin ext4 failed ({}): {}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }

        let actual_size = fs::metadata(&tmp_img)?.len();
        if actual_size != volume_size_bytes {
            return Err(KelsonError::ExternalTool(format!(
                "thin ext4 size mismatch: expected {volume_size_bytes}, got {actual_size}"
            )));
        }
        fs::rename(&tmp_img, dest_img)?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = fs::remove_file(&tmp_img);
        return Err(e);
    }
    Ok(())
}

/// Ingests a sparse ext4 image into content-addressed 64 KiB ([`TIERED_CHUNK_SIZE`]) chunks using
/// Linux/Unix `SEEK_DATA` / `SEEK_HOLE` to skip sparse zero holes in O(allocated data extents).
///
/// All-zero 64 KiB chunks (including zeroed inode tables) are skipped without invoking `on_chunk`
/// and remain absent from the returned [`SparseChunkMap`].
pub fn ingest_sparse_ext4_to_chunks(
    img_path: &Path,
    mut on_chunk: impl FnMut(
        u32,
        [u8; 32],
        &[u8; crate::ext4_chunk_reader::TIERED_CHUNK_SIZE],
    ) -> Result<()>,
) -> Result<crate::ext4_chunk_reader::SparseChunkMap> {
    use crate::ext4_chunk_reader::{SparseChunkMap, TIERED_CHUNK_SIZE, is_zero_chunk};

    let file = fs::File::open(img_path)?;
    let volume_size_bytes = file.metadata()?.len();
    if volume_size_bytes == 0 {
        return Ok(SparseChunkMap::new(0));
    }

    let chunk_size_u64 = TIERED_CHUNK_SIZE as u64;
    let total_chunks = volume_size_bytes.div_ceil(chunk_size_u64);
    if total_chunks > u64::from(u32::MAX) {
        return Err(KelsonError::InvalidArgument(format!(
            "ext4 image {volume_size_bytes} bytes exceeds maximum addressable chunk count"
        )));
    }

    let mut chunks: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    let mut chunk_buf = Box::new([0u8; TIERED_CHUNK_SIZE]);

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;

        let fd = file.as_raw_fd();
        let mut pos: u64 = 0;
        let mut use_linear_fallback = false;

        while pos < volume_size_bytes {
            let pos_off = libc::off_t::try_from(pos).map_err(|_| {
                KelsonError::InvalidArgument(format!("file offset {pos} overflows off_t"))
            })?;
            // SAFETY: `fd` is a valid open descriptor owned by `file` for the duration of the loop.
            let data_off = unsafe { libc::lseek(fd, pos_off, libc::SEEK_DATA) };
            if data_off < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => break, // Remaining tail of the file is a sparse hole.
                    Some(libc::EINVAL | libc::EOPNOTSUPP) => {
                        use_linear_fallback = true;
                        break;
                    }
                    _ => return Err(err.into()),
                }
            }
            let data_start = data_off as u64;
            if data_start >= volume_size_bytes {
                break;
            }

            // SAFETY: `fd` is valid and `data_off` is a valid in-range offset.
            let hole_off = unsafe { libc::lseek(fd, data_off, libc::SEEK_HOLE) };
            let hole_start = if hole_off < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
                    use_linear_fallback = true;
                    break;
                }
                return Err(err.into());
            } else {
                (hole_off as u64).min(volume_size_bytes)
            };

            if hole_start <= data_start {
                use_linear_fallback = true;
                break;
            }

            let first_chunk = data_start / chunk_size_u64;
            let last_chunk_excl = hole_start.div_ceil(chunk_size_u64);

            for chunk_idx_u64 in first_chunk..last_chunk_excl {
                let offset = chunk_idx_u64 * chunk_size_u64;
                let to_read = (volume_size_bytes - offset).min(chunk_size_u64) as usize;
                file.read_exact_at(&mut chunk_buf[..to_read], offset)?;
                if to_read < TIERED_CHUNK_SIZE {
                    chunk_buf[to_read..].fill(0);
                }
                if is_zero_chunk(&chunk_buf) {
                    continue;
                }
                let hash = *blake3::hash(chunk_buf.as_slice()).as_bytes();
                let chunk_idx = chunk_idx_u64 as u32;
                on_chunk(chunk_idx, hash, &chunk_buf)?;
                chunks.insert(chunk_idx, hash);
            }

            // Advance strictly to the next chunk boundary past this data span so pos always progresses.
            pos = last_chunk_excl
                .saturating_mul(chunk_size_u64)
                .max(pos.saturating_add(chunk_size_u64));
        }

        if use_linear_fallback {
            let start_chunk = pos / chunk_size_u64;
            for chunk_idx_u64 in start_chunk..total_chunks {
                let offset = chunk_idx_u64 * chunk_size_u64;
                let to_read = (volume_size_bytes - offset).min(chunk_size_u64) as usize;
                file.read_exact_at(&mut chunk_buf[..to_read], offset)?;
                if to_read < TIERED_CHUNK_SIZE {
                    chunk_buf[to_read..].fill(0);
                }
                if is_zero_chunk(&chunk_buf) {
                    continue;
                }
                let hash = *blake3::hash(chunk_buf.as_slice()).as_bytes();
                let chunk_idx = chunk_idx_u64 as u32;
                on_chunk(chunk_idx, hash, &chunk_buf)?;
                chunks.insert(chunk_idx, hash);
            }
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        use std::io::Read;
        let mut reader = file;
        for chunk_idx_u64 in 0..total_chunks {
            let offset = chunk_idx_u64 * chunk_size_u64;
            let to_read = (volume_size_bytes - offset).min(chunk_size_u64) as usize;
            reader.read_exact(&mut chunk_buf[..to_read])?;
            if to_read < TIERED_CHUNK_SIZE {
                chunk_buf[to_read..].fill(0);
            }
            if is_zero_chunk(&chunk_buf) {
                continue;
            }
            let hash = *blake3::hash(chunk_buf.as_slice()).as_bytes();
            let chunk_idx = chunk_idx_u64 as u32;
            on_chunk(chunk_idx, hash, &chunk_buf)?;
            chunks.insert(chunk_idx, hash);
        }
    }

    Ok(SparseChunkMap {
        volume_size_bytes,
        chunk_size: TIERED_CHUNK_SIZE as u32,
        chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::WorkspaceStore;
    use kelson_core::{BranchName, InMemoryObjectStore, Provenance};
    use std::sync::Arc;

    #[test]
    fn scan_dir_enforces_entry_and_byte_caps_and_deduplicates_hardlinks() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let base_tree = FileTree::new();
        let policy = SubtreePolicy::default();

        // 1. Entry count cap rejects directories exceeding max_entries.
        let dir_entries = tempfile::tempdir().unwrap();
        for i in 0..5 {
            fs::write(dir_entries.path().join(format!("f{i}.txt")), b"hi").unwrap();
        }
        let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
        let err = replay_dir_delta_to_tx_with_budget(
            &base_tree,
            dir_entries.path(),
            &policy,
            &mut tx,
            ScanBudget::new(3, MAX_SCAN_TOTAL_BYTES),
        )
        .unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(_))
                && err.to_string().contains("MAX_SCAN_ENTRIES"),
            "expected MAX_SCAN_ENTRIES error, got {err:?}"
        );

        // 2. Hardlink amplification: 4 hardlinks to a 1024-byte file exceed a 3000-byte budget
        //    and fail closed without reading every hardlink redundantly.
        let dir_hl = tempfile::tempdir().unwrap();
        let payload = vec![b'x'; 1024];
        let src = dir_hl.path().join("f0.bin");
        fs::write(&src, &payload).unwrap();
        for i in 1..4 {
            fs::hard_link(&src, dir_hl.path().join(format!("f{i}.bin"))).unwrap();
        }
        let mut tx_hl_ok = store.begin(&ws, &main, Provenance::system()).unwrap();
        let deltas = replay_dir_delta_to_tx_with_budget(
            &base_tree,
            dir_hl.path(),
            &policy,
            &mut tx_hl_ok,
            ScanBudget::new(100, 4096),
        )
        .unwrap();
        assert_eq!(deltas, 4);
        assert_eq!(
            tx_hl_ok.working_tree().get("f0.bin").unwrap().blob_hash,
            tx_hl_ok.working_tree().get("f3.bin").unwrap().blob_hash
        );

        let mut tx_hl_cap = store.begin(&ws, &main, Provenance::system()).unwrap();
        let err_bytes = replay_dir_delta_to_tx_with_budget(
            &base_tree,
            dir_hl.path(),
            &policy,
            &mut tx_hl_cap,
            ScanBudget::new(100, 3000),
        )
        .unwrap_err();
        assert!(
            matches!(err_bytes, KelsonError::InvalidArgument(_))
                && err_bytes.to_string().contains("MAX_SCAN_TOTAL_BYTES"),
            "expected MAX_SCAN_TOTAL_BYTES error, got {err_bytes:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scan_dir_unix_openat_handles_fifo_without_blocking_and_does_not_follow_symlinks() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let base_tree = FileTree::new();
        let policy = SubtreePolicy::default();

        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"host-secret").unwrap();

        let workdir = tempfile::tempdir().unwrap();
        fs::create_dir_all(workdir.path().join("sub")).unwrap();
        fs::write(workdir.path().join("sub/ok.txt"), b"hello").unwrap();
        // Relative internal symlink succeeds; FIFO is ignored without blocking.
        symlink("ok.txt", workdir.path().join("sub/link.txt")).unwrap();
        let fifo_path = workdir.path().join("sub/pipe.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
        let deltas = replay_dir_delta_to_tx(&base_tree, workdir.path(), &policy, &mut tx).unwrap();
        assert!(deltas >= 3);
        assert!(tx.working_tree().get("sub/ok.txt").is_some());
        assert_eq!(
            tx.working_tree()
                .get("sub/link.txt")
                .unwrap()
                .symlink_target
                .as_deref(),
            Some("ok.txt")
        );
        assert!(tx.working_tree().get("sub/pipe.fifo").is_none());

        // Symlinked directory pointing outside workspace is recorded as symlink (and rejected by
        // symlink validation), NEVER traversed via openat(O_DIRECTORY | O_NOFOLLOW).
        symlink(outside.path(), workdir.path().join("escape_dir")).unwrap();
        let mut tx2 = store.begin(&ws, &main, Provenance::system()).unwrap();
        let err =
            replay_dir_delta_to_tx(&base_tree, workdir.path(), &policy, &mut tx2).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "expected escaping symlink rejection, got {err:?}"
        );
    }

    #[test]
    fn ext4_default_root_owner_is_non_root_1000() {
        // Unless explicitly overridden by env vars, default root_owner matches non-root guest exec.
        if std::env::var_os("KELSON_FC_EXEC_UID").is_none()
            && std::env::var_os("KELSON_FC_EXEC_GID").is_none()
            && std::env::var_os("KELSON_FC_ALLOW_ROOT_EXEC").is_none()
        {
            assert_eq!(configured_ext4_root_owner(), (1000, 1000));
        }

        // Pure resolver covers all KELSON_FC_EXEC_UID / GID / ALLOW_ROOT_EXEC combinations.
        assert_eq!(
            resolve_ext4_root_owner_values(None, None, None),
            (1000, 1000)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(None, None, Some("1")),
            (0, 0)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(None, None, Some("true")),
            (0, 0)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(None, None, Some("yes")),
            (0, 0)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(None, None, Some("ON")),
            (0, 0)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(Some("2000"), None, None),
            (2000, 2000)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(Some("2000"), Some("3000"), None),
            (2000, 3000)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(None, Some("3000"), None),
            (1000, 3000)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(None, Some("3000"), Some("yes")),
            (0, 3000)
        );
        assert_eq!(
            resolve_ext4_root_owner_values(Some("0"), None, None),
            (0, 0)
        );
    }

    #[test]
    fn ingest_sparse_ext4_skips_holes_and_zero_chunks_with_unaligned_tail() {
        use crate::ext4_chunk_reader::TIERED_CHUNK_SIZE;
        use std::io::{Seek, SeekFrom, Write};

        let tmp = tempfile::tempdir().unwrap();

        // Validation checks on create_thin_ext4_from_dir.
        assert!(matches!(
            create_thin_ext4_from_dir(None, &tmp.path().join("bad.img"), 4097, 1000, 1000),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            create_thin_ext4_from_dir(
                Some(&tmp.path().join("does-not-exist")),
                &tmp.path().join("bad2.img"),
                16 * 1024 * 1024,
                1000,
                1000
            ),
            Err(KelsonError::InvalidArgument(_))
        ));

        // Build a 1 GiB + 12345 byte sparse file with:
        // - two disjoint writes inside chunk 0 (offset 4096 and offset 16384),
        // - an explicit all-zero write in chunk 10 (must be skipped!),
        // - a real write in chunk 1000,
        // - a non-zero unaligned tail in the final partial chunk.
        let sparse_path = tmp.path().join("sparse.bin");
        let total_size: u64 = 1024 * 1024 * 1024 + 12_345;
        let last_chunk_idx = (total_size / (TIERED_CHUNK_SIZE as u64)) as u32;
        {
            let mut f = fs::File::create(&sparse_path).unwrap();
            f.set_len(total_size).unwrap();
            f.seek(SeekFrom::Start(4096)).unwrap();
            f.write_all(b"FIRST_SPAN_IN_CHUNK_0").unwrap();
            f.seek(SeekFrom::Start(16_384)).unwrap();
            f.write_all(b"SECOND_SPAN_IN_CHUNK_0").unwrap();
            f.seek(SeekFrom::Start(10 * (TIERED_CHUNK_SIZE as u64)))
                .unwrap();
            f.write_all(&[0u8; TIERED_CHUNK_SIZE]).unwrap();
            f.seek(SeekFrom::Start(1000 * (TIERED_CHUNK_SIZE as u64) + 77))
                .unwrap();
            f.write_all(b"CHUNK_1000_DATA").unwrap();
            f.seek(SeekFrom::Start(total_size - 8)).unwrap();
            f.write_all(b"END_TAIL").unwrap();
        }

        let mut seen: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let map = ingest_sparse_ext4_to_chunks(&sparse_path, |idx, hash, buf| {
            assert_eq!(hash, *blake3::hash(buf.as_slice()).as_bytes());
            assert!(
                !seen.contains_key(&idx),
                "chunk {idx} must never be emitted twice"
            );
            seen.insert(idx, buf.to_vec());
            Ok(())
        })
        .unwrap();

        assert_eq!(map.volume_size_bytes, total_size);
        assert_eq!(map.chunks.len(), 3);
        assert!(map.chunks.contains_key(&0));
        assert!(!map.chunks.contains_key(&10)); // all-zero written chunk skipped!
        assert!(map.chunks.contains_key(&1000));
        assert!(map.chunks.contains_key(&last_chunk_idx));

        // Verify both disjoint spans inside chunk 0 were preserved intact.
        assert_eq!(&seen[&0][4096..4096 + 21], b"FIRST_SPAN_IN_CHUNK_0");
        assert_eq!(&seen[&0][16_384..16_384 + 22], b"SECOND_SPAN_IN_CHUNK_0");
        assert_eq!(&seen[&1000][77..77 + 15], b"CHUNK_1000_DATA");
        let tail_off = (total_size % (TIERED_CHUNK_SIZE as u64)) as usize;
        assert_eq!(&seen[&last_chunk_idx][tail_off - 8..tail_off], b"END_TAIL");
        assert!(seen[&last_chunk_idx][tail_off..].iter().all(|&b| b == 0));
    }

    #[test]
    fn stage_tree_to_dir_rejects_non_canonical_symlink_keys_and_ancestor_collisions() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let cas = CasStore::new(obj);
        let h = cas.put_bytes(b"pwn").unwrap();

        let outside = tempfile::tempdir().unwrap();
        let mut tree = FileTree::new();
        // Non-canonical trailing-slash symlink key `"a/"` pointing outside + `"a/pwn"`!
        tree.files.insert(
            "a/".to_string(),
            crate::tree::FileEntry {
                path: "a/".to_string(),
                blob_hash: VersionId::from_bytes(outside.path().to_string_lossy().as_bytes()),
                size: 1,
                mode: 0o777,
                executable: false,
                symlink_target: Some(outside.path().to_string_lossy().into_owned()),
                mtime_ms: 0,
            },
        );
        tree.files.insert(
            "a/pwn".to_string(),
            crate::tree::FileEntry {
                path: "a/pwn".to_string(),
                blob_hash: h,
                size: 3,
                mode: 0o644,
                executable: false,
                symlink_target: None,
                mtime_ms: 0,
            },
        );

        let stage_dir = tempfile::tempdir().unwrap();
        let err = stage_tree_to_dir(&cas, &tree, stage_dir.path()).unwrap_err();
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        assert!(
            !outside.path().join("pwn").exists(),
            "host write via non-canonical symlink key MUST be blocked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scan_dir_unix_rejects_backslash_filenames_instead_of_rewriting_paths() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let base_tree = FileTree::new();
        let policy = SubtreePolicy::default();

        let work = tempfile::tempdir().unwrap();
        fs::write(work.path().join(r"src\spoofed.rs"), b"evil").unwrap();

        let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
        let err = replay_dir_delta_to_tx(&base_tree, work.path(), &policy, &mut tx).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "backslash filename on Unix must be rejected, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn replay_dir_and_ext4_handle_atomic_symlink_swaps_in_any_order() {
        use std::os::unix::fs::symlink;

        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        // Base tree: a -> b, b -> real.txt (valid acyclic chain).
        let mut tx0 = store.begin(&ws, &main, Provenance::system()).unwrap();
        tx0.write("real.txt", b"hello\n", false).unwrap();
        tx0.write_symlink("b", "real.txt").unwrap();
        tx0.write_symlink("a", "b").unwrap();
        let c0 = tx0.commit("base chain").unwrap();
        let base_tree = store.load_tree_at(&ws, &c0.id).unwrap();

        // Swapped state on disk: a -> real.txt, b -> a (still completely valid and acyclic!).
        let work = tempfile::tempdir().unwrap();
        fs::write(work.path().join("real.txt"), b"hello\n").unwrap();
        symlink("real.txt", work.path().join("a")).unwrap();
        symlink("a", work.path().join("b")).unwrap();

        // 1. Directory replay handles swap cleanly regardless of readdir order.
        let b_dir = BranchName::new("swap-dir");
        store.fork_branch(&ws, &c0.id, &b_dir).unwrap();
        let mut tx_d = store.begin(&ws, &b_dir, Provenance::system()).unwrap();
        replay_dir_delta_to_tx(&base_tree, work.path(), store.policy(), &mut tx_d).unwrap();
        let c_d = tx_d.commit("swapped dir").unwrap();
        let td = store.load_tree_at(&ws, &c_d.id).unwrap();
        assert_eq!(
            td.get("a").unwrap().symlink_target.as_deref(),
            Some("real.txt")
        );
        assert_eq!(td.get("b").unwrap().symlink_target.as_deref(), Some("a"));

        // 2. Ext4 replay handles the exact same swap cleanly too.
        let img_dir = tempfile::tempdir().unwrap();
        let img = img_dir.path().join("swapped.ext4");
        synthesize_ext4_fixed_size(store.cas(), &td, &img, 8 * 1024 * 1024).unwrap();
        let b_ext = BranchName::new("swap-ext4");
        store.fork_branch(&ws, &c0.id, &b_ext).unwrap();
        let mut tx_e = store.begin(&ws, &b_ext, Provenance::system()).unwrap();
        replay_ext4_delta_to_tx(&base_tree, &img, store.policy(), &mut tx_e).unwrap();
        let c_e = tx_e.commit("swapped ext4").unwrap();
        let te = store.load_tree_at(&ws, &c_e.id).unwrap();
        assert_eq!(
            te.get("a").unwrap().symlink_target.as_deref(),
            Some("real.txt")
        );
        assert_eq!(te.get("b").unwrap().symlink_target.as_deref(), Some("a"));
    }

    #[cfg(unix)]
    #[test]
    fn debugfs_mode_fixup_restores_mode_000_on_quoted_filename_and_read_file_bounds_size() {
        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();

        let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
        tx.write_with_mode("secret\"key.bin", b"locked-quoted", 0o000)
            .unwrap();
        tx.mkdir("adir", true).unwrap();
        let c = tx.commit("quoted mode 000").unwrap();
        let tree = store.load_tree_at(&ws, &c.id).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("quoted.ext4");
        synthesize_ext4(store.cas(), &tree, &img).unwrap();

        // Mode 0o000 on filename containing `"` MUST be restored via `<inode>` and verified!
        let index = build_sidecar_index(&img).unwrap();
        assert_eq!(index.entries["secret\"key.bin"].mode & 0o777, 0o000);
        assert_eq!(
            read_file_from_ext4(&img, "secret\"key.bin").unwrap(),
            b"locked-quoted"
        );
        // read_file_from_ext4 maps directory error to InvalidArgument (NOT NotFound!) and missing to NotFound.
        assert!(matches!(
            read_file_from_ext4(&img, "adir"),
            Err(KelsonError::InvalidArgument(_))
        ));
        assert!(matches!(
            read_file_from_ext4(&img, "nope.txt"),
            Err(KelsonError::NotFound(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ext4_sidecar_and_replay_handle_non_utf8_names_cleanly() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let bad_dir = src.join(OsStr::from_bytes(b"dir_\xff"));
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join(OsStr::from_bytes(b"f_\xfe.txt")), b"hi").unwrap();

        let img = tmp.path().join("non_utf8.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 16 * 1024 * 1024, 1000, 1000).unwrap();

        // build_sidecar_index traverses non-UTF-8 directories cleanly via raw Ext4PathBuf without NotFound.
        let idx = build_sidecar_index(&img).unwrap();
        assert!(idx.entries.keys().any(|k| k.contains("f_")));

        // replay_ext4_delta_to_tx rejects non-UTF-8 State filenames cleanly with InvalidArgument (not NotFound).
        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let mut tx = store
            .begin(
                &init.workspace_id,
                &BranchName::main_branch(),
                Provenance::system(),
            )
            .unwrap();
        let err =
            replay_ext4_delta_to_tx(&FileTree::new(), &img, store.policy(), &mut tx).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(_)),
            "non-UTF-8 State filename must return InvalidArgument, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_file_from_ext4_enforces_workspace_symlink_containment_and_readlinkat_rejects_non_utf8()
    {
        use std::ffi::{CString, OsStr};
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_sym");
        fs::create_dir_all(src.join("etc")).unwrap();
        fs::create_dir_all(src.join("real")).unwrap();
        fs::write(src.join("etc/passwd"), b"in-volume-decoy\n").unwrap();
        fs::write(src.join("real/hello.txt"), b"inside-workspace\n").unwrap();
        symlink("/etc/passwd", src.join("ext_escape")).unwrap();
        symlink("/workspace/real/hello.txt", src.join("ws_ok")).unwrap();
        symlink("real/hello.txt/", src.join("file_with_slash")).unwrap();

        let img = tmp.path().join("sym_contain.ext4");
        create_thin_ext4_from_dir(Some(&src), &img, 16 * 1024 * 1024, 1000, 1000).unwrap();

        // Both path-based and reader-based helpers enforce `/workspace` symlink containment.
        assert_eq!(
            read_file_from_ext4(&img, "ws_ok").unwrap(),
            b"inside-workspace\n"
        );
        let img_bytes = fs::read(&img).unwrap();
        assert_eq!(
            read_file_from_ext4_reader(Box::new(img_bytes.clone()), "ws_ok").unwrap(),
            b"inside-workspace\n"
        );
        assert!(matches!(
            read_file_from_ext4(&img, "ext_escape"),
            Err(KelsonError::NotFound(_))
        ));
        assert!(matches!(
            read_file_from_ext4_reader(Box::new(img_bytes.clone()), "ext_escape"),
            Err(KelsonError::NotFound(_))
        ));
        // Trailing slash / `/.` on regular files or symlink targets rejected as not a directory.
        for bad in [
            "real/hello.txt/",
            "real/hello.txt/.",
            "ws_ok/",
            "file_with_slash",
        ] {
            assert!(
                matches!(
                    read_file_from_ext4(&img, bad),
                    Err(KelsonError::InvalidArgument(_))
                ),
                "read_file_from_ext4({bad:?}) must reject non-directory"
            );
            assert!(
                matches!(
                    read_file_from_ext4_reader(Box::new(img_bytes.clone()), bad),
                    Err(KelsonError::InvalidArgument(_))
                ),
                "read_file_from_ext4_reader({bad:?}) must reject non-directory"
            );
        }

        // readlinkat_rel must reject non-UTF-8 symlink targets with InvalidArgument (not lossy U+FFFD).
        let link_dir = tmp.path().join("non_utf8_link");
        fs::create_dir_all(&link_dir).unwrap();
        symlink(
            OsStr::from_bytes(b"target_\xff_raw"),
            link_dir.join("bad_sym"),
        )
        .unwrap();
        let dir_file = fs::File::open(&link_dir).unwrap();
        let c_name = CString::new("bad_sym").unwrap();
        let err = readlinkat_rel(dir_file.as_raw_fd(), &c_name).unwrap_err();
        assert!(
            matches!(err, KelsonError::InvalidArgument(ref m) if m.contains("UTF-8")),
            "non-UTF-8 symlink target must return InvalidArgument, got {err:?}"
        );
    }

    #[test]
    fn ext4_sidecar_and_replay_reject_shared_dir_blocks_dummy_storms_and_deep_chain_budgets() {
        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let build_nocsum_ext4 = |src: &Path, img: &Path| {
            let out = Command::new(&mke2fs)
                .args([
                    "-t",
                    "ext4",
                    "-O",
                    "^has_journal,^metadata_csum,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
                    "-b",
                    "4096",
                    "-d",
                    &src.to_string_lossy(),
                    "-F",
                    "--",
                    &img.to_string_lossy(),
                    "16M",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
        let read_u32 =
            |b: &[u8], off: usize| u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        let inode_offset = |img: &[u8], ino: u32| -> usize {
            let inodes_per_group = read_u32(img, 1024 + 0x28);
            let inode_size = usize::from(read_u16(img, 1024 + 0x58));
            let is_64bit = (read_u32(img, 1024 + 0x60) & 0x80) != 0;
            let desc_size = if is_64bit {
                usize::from(read_u16(img, 1024 + 0xFE))
            } else {
                32
            };
            let g = ((ino - 1) / inodes_per_group) as usize;
            let idx = ((ino - 1) % inodes_per_group) as usize;
            let bgd_off = 4096 + g * desc_size;
            let it_lo = u64::from(read_u32(img, bgd_off + 0x08));
            let it_hi = if is_64bit {
                u64::from(read_u32(img, bgd_off + 0x28))
            } else {
                0
            };
            let it_blk = (it_hi << 32) | it_lo;
            (it_blk as usize) * 4096 + idx * inode_size
        };
        fn collect_extent_leaf_blocks(img: &[u8], node: &[u8], out: &mut Vec<usize>) {
            let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
            let read_u32 = |b: &[u8], off: usize| {
                u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
            };
            let eh_entries = usize::from(read_u16(node, 2));
            let eh_depth = read_u16(node, 6);
            if eh_depth == 0 {
                for i in 0..eh_entries {
                    let e = &node[(i + 1) * 12..(i + 2) * 12];
                    let ee_len = usize::from(read_u16(e, 4));
                    let start =
                        ((u64::from(read_u16(e, 6)) << 32) | u64::from(read_u32(e, 8))) as usize;
                    for d in 0..ee_len {
                        out.push(start + d);
                    }
                }
            } else {
                for i in 0..eh_entries {
                    let e = &node[(i + 1) * 12..(i + 2) * 12];
                    let child_blk =
                        ((u64::from(read_u16(e, 8)) << 32) | u64::from(read_u32(e, 4))) as usize;
                    collect_extent_leaf_blocks(
                        img,
                        &img[child_blk * 4096..(child_blk + 1) * 4096],
                        out,
                    );
                }
            }
        }
        let dir_extent_blocks = |img: &[u8], ino: u32| -> Vec<usize> {
            let off = inode_offset(img, ino);
            let mut blks = Vec::new();
            collect_extent_leaf_blocks(img, &img[off + 0x28..off + 0x28 + 60], &mut blks);
            blks
        };
        let lookup_child_ino = |img: &[u8], dir_ino: u32, target: &[u8]| -> u32 {
            for blk in dir_extent_blocks(img, dir_ino) {
                let base = blk * 4096;
                let mut off = 0usize;
                while off + 8 <= 4096 {
                    let e_ino = read_u32(img, base + off);
                    let rec_len = usize::from(read_u16(img, base + off + 4));
                    if rec_len < 8 || off + rec_len > 4096 {
                        break;
                    }
                    let nlen = usize::from(img[base + off + 6]);
                    if e_ino != 0
                        && 8 + nlen <= rec_len
                        && &img[base + off + 8..base + off + 8 + nlen] == target
                    {
                        return e_ino;
                    }
                    off += rec_len;
                }
            }
            panic!("child {:?} not found in dir inode {dir_ino}", target);
        };

        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let base_tree = FileTree::new();
        let policy = SubtreePolicy::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Cross-inode shared dir block fails closed in build_sidecar_index and replay_ext4_delta_to_tx.
        {
            let src = tmp.path().join("shared_bridge");
            fs::create_dir_all(src.join("a")).unwrap();
            fs::create_dir_all(src.join("b")).unwrap();
            fs::write(src.join("a/one.txt"), b"one").unwrap();
            fs::write(src.join("b/two.txt"), b"two").unwrap();
            let img = tmp.path().join("shared_bridge.ext4");
            build_nocsum_ext4(&src, &img);

            let mut bytes = fs::read(&img).unwrap();
            let a_ino = lookup_child_ino(&bytes, 2, b"a");
            let b_ino = lookup_child_ino(&bytes, 2, b"b");
            let a_off = inode_offset(&bytes, a_ino);
            let b_off = inode_offset(&bytes, b_ino);
            let a_size = bytes[a_off + 0x04..a_off + 0x08].to_vec();
            let a_flags = bytes[a_off + 0x20..a_off + 0x24].to_vec();
            let a_iblock = bytes[a_off + 0x28..a_off + 0x28 + 60].to_vec();
            bytes[b_off + 0x04..b_off + 0x08].copy_from_slice(&a_size);
            bytes[b_off + 0x20..b_off + 0x24].copy_from_slice(&a_flags);
            bytes[b_off + 0x28..b_off + 0x28 + 60].copy_from_slice(&a_iblock);
            fs::write(&img, &bytes).unwrap();

            let err_idx = build_sidecar_index(&img).unwrap_err();
            assert!(
                matches!(err_idx, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
                "build_sidecar_index must reject cross-inode shared dir block, got {err_idx:?}"
            );
            let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
            let err_replay =
                replay_ext4_delta_to_tx(&base_tree, &img, &policy, &mut tx).unwrap_err();
            assert!(
                matches!(err_replay, KelsonError::Storage(ref s) if s.contains("duplicate directory data block")),
                "replay_ext4_delta_to_tx must reject cross-inode shared dir block, got {err_replay:?}"
            );
        }

        // 2. Dummy `(entry_ino == 0, rec_len == 8)` slot storm fails closed in both walkers.
        {
            let src = tmp.path().join("storm_bridge");
            fs::create_dir_all(src.join("storm")).unwrap();
            for i in 0..450 {
                fs::write(
                    src.join(format!("storm/padding_entry_long_name_{i:04}.txt")),
                    b"x",
                )
                .unwrap();
            }
            let img = tmp.path().join("storm_bridge.ext4");
            build_nocsum_ext4(&src, &img);

            let mut bytes = fs::read(&img).unwrap();
            let storm_ino = lookup_child_ino(&bytes, 2, b"storm");
            let blks = dir_extent_blocks(&bytes, storm_ino);
            assert!(blks.len() >= 3);
            for blk in blks {
                let base = blk * 4096;
                for s in 0..512 {
                    let off = base + s * 8;
                    bytes[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
                    bytes[off + 4..off + 6].copy_from_slice(&8u16.to_le_bytes());
                    bytes[off + 6] = 0;
                    bytes[off + 7] = 0;
                }
            }
            fs::write(&img, &bytes).unwrap();

            let err_idx = build_sidecar_index_with_budget(&img, 5).unwrap_err();
            assert!(
                matches!(err_idx, KelsonError::InvalidArgument(ref s) if s.contains("raw record budget")),
                "build_sidecar_index_with_budget must cap dummy slots, got {err_idx:?}"
            );
            let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
            let err_replay = replay_ext4_delta_to_tx_with_budget(
                &base_tree,
                &img,
                &policy,
                &mut tx,
                ScanBudget::new(5, MAX_SCAN_TOTAL_BYTES),
            )
            .unwrap_err();
            assert!(
                matches!(err_replay, KelsonError::InvalidArgument(ref s) if s.contains("raw record budget")),
                "replay_ext4_delta_to_tx_with_budget must cap dummy slots, got {err_replay:?}"
            );
        }

        // 3. Deep chain with distinct blocks obeys traversal-wide entry budget in both walkers.
        {
            let src = tmp.path().join("chain_bridge");
            let mut cur = src.clone();
            for depth in 0..8 {
                fs::create_dir_all(&cur).unwrap();
                for f in 0..30 {
                    fs::write(cur.join(format!("f_{depth}_{f:02}.txt")), b"v").unwrap();
                }
                cur = cur.join("d");
            }
            let img = tmp.path().join("chain_bridge.ext4");
            build_nocsum_ext4(&src, &img);

            let err_idx = build_sidecar_index_with_budget(&img, 100).unwrap_err();
            assert!(
                matches!(err_idx, KelsonError::InvalidArgument(ref s) if s.contains("MAX_SCAN_ENTRIES")),
                "build_sidecar_index_with_budget must enforce traversal-wide budget, got {err_idx:?}"
            );
            let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
            let err_replay = replay_ext4_delta_to_tx_with_budget(
                &base_tree,
                &img,
                &policy,
                &mut tx,
                ScanBudget::new(100, MAX_SCAN_TOTAL_BYTES),
            )
            .unwrap_err();
            assert!(
                matches!(err_replay, KelsonError::InvalidArgument(ref s) if s.contains("MAX_SCAN_ENTRIES")),
                "replay_ext4_delta_to_tx_with_budget must enforce traversal-wide budget, got {err_replay:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn round6f_superblock_bgd_oom_and_oversized_symlink_fail_closed_across_all_ext4_entry_points() {
        use crate::ext4_chunk_reader::{
            ChunkReadProvider, MemChunkProvider, SparseChunkMap, TIERED_CHUNK_SIZE,
            ZeroVmExt4Volume,
        };
        use crate::store::WorkspaceStore;
        use kelson_core::{BranchName, InMemoryObjectStore, Provenance};
        use std::os::unix::fs::symlink;
        use std::sync::Arc;

        let Ok(mke2fs) = locate_tool("mke2fs") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_r6f");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello\n").unwrap();
        symlink("a.txt", src.join("big_sym")).unwrap();

        let base_img = tmp.path().join("base_nocsum.ext4");
        let mk = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-O",
                "^has_journal,^metadata_csum,^inline_data,^ea_inode,^large_dir,^meta_bg,^orphan_file,^encrypt,^casefold",
                "-b",
                "4096",
                "-d",
                &src.to_string_lossy(),
                "-F",
                "--",
                &base_img.to_string_lossy(),
                "16M",
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mke2fs failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );
        let base_bytes = fs::read(&base_img).unwrap();

        let obj = Arc::new(InMemoryObjectStore::new());
        let store = WorkspaceStore::new(obj);
        let init = store.create_workspace(None).unwrap();
        let ws = init.workspace_id;
        let main = BranchName::main_branch();
        let base_tree = FileTree::new();
        let policy = SubtreePolicy::default();

        let bytes_to_vol = |raw: &[u8]| -> ZeroVmExt4Volume {
            let prov = Arc::new(MemChunkProvider::new());
            let mut map = SparseChunkMap::new(raw.len() as u64);
            for (cidx, chunk) in raw.as_chunks::<TIERED_CHUNK_SIZE>().0.iter().enumerate() {
                map.chunks.insert(cidx as u32, prov.insert_bytes(chunk));
            }
            let dyn_prov: Arc<dyn ChunkReadProvider> = prov;
            ZeroVmExt4Volume::new(Arc::new(map), dyn_prov)
        };

        // 1. Crafted superblocks that would OOM `ext4-view 1.0.0`'s `Ext4::load` (`BlockCache::new`
        //    18 GiB on `s_log_block_size = 21`, `BlockGroupDescriptor::read_all` 64 GiB on
        //    `s_blocks_per_group = 1, s_blocks_count_lo = u32::MAX`, and 32-bit non-zero
        //    `s_blocks_count_hi = 1`) must fail closed across EVERY `Ext4::load*` entry point!
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("log_block_size_21_oom", {
                let mut b = base_bytes.clone();
                b[1024 + 0x18..1024 + 0x1C].copy_from_slice(&21u32.to_le_bytes());
                b
            }),
            ("bgd_u32_max_oom", {
                let mut b = base_bytes.clone();
                b[1024 + 0x04..1024 + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
                b[1024 + 0x20..1024 + 0x24].copy_from_slice(&1u32.to_le_bytes());
                b
            }),
            ("32bit_nonzero_blocks_hi", {
                let mut b = base_bytes.clone();
                let mut incompat =
                    u32::from_le_bytes(b[1024 + 0x60..1024 + 0x64].try_into().unwrap());
                incompat &= !0x80; // clear 64BIT
                b[1024 + 0x60..1024 + 0x64].copy_from_slice(&incompat.to_le_bytes());
                b[1024 + 0x150..1024 + 0x154].copy_from_slice(&1u32.to_le_bytes());
                b
            }),
        ];
        for (label, crafted) in cases {
            let crafted_path = tmp.path().join(format!("{label}.ext4"));
            fs::write(&crafted_path, &crafted).unwrap();

            let vol = bytes_to_vol(&crafted);
            assert!(
                vol.open_ext4().is_err(),
                "{label}: ZeroVmExt4Volume::open_ext4 must reject before Ext4::load"
            );
            assert!(
                vol.stat("a.txt").is_err(),
                "{label}: ZeroVmExt4Volume::stat must reject before Ext4::load"
            );
            assert!(
                build_sidecar_index(&crafted_path).is_err(),
                "{label}: build_sidecar_index must reject before Ext4::load_from_path"
            );
            let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
            assert!(
                replay_ext4_delta_to_tx(&base_tree, &crafted_path, &policy, &mut tx).is_err(),
                "{label}: replay_ext4_delta_to_tx must reject before Ext4::load_from_path"
            );
            assert!(
                read_file_from_ext4(&crafted_path, "a.txt").is_err(),
                "{label}: read_file_from_ext4 must reject before Ext4::load_from_path"
            );
            assert!(
                read_file_from_ext4_reader(Box::new(crafted), "a.txt").is_err(),
                "{label}: read_file_from_ext4_reader must reject before Ext4::load"
            );
        }

        // 2. Sparse multi-GiB symlink inode (`i_size = 4 GiB` on `big_sym`) must fail closed
        //    BEFORE `ext4-view`'s `read_link` allocates `vec![0; i_size]`.
        {
            let mut raw = base_bytes.clone();
            let mut raw_reader = FileRawExt4Reader::open(&base_img).unwrap();
            let layout = Ext4Layout::read(&mut raw_reader).unwrap();
            let sym_ino = layout
                .lookup_path_inode(&mut raw_reader, "big_sym")
                .unwrap()
                .expect("big_sym inode");

            // Compute inode byte offset and patch `i_size_lo = 0, i_size_hi = 1` (4 GiB).
            let read_u16 = |b: &[u8], off: usize| u16::from_le_bytes([b[off], b[off + 1]]);
            let read_u32 = |b: &[u8], off: usize| {
                u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
            };
            let inodes_per_group = read_u32(&raw, 1024 + 0x28);
            let inode_size = usize::from(read_u16(&raw, 1024 + 0x58));
            let is_64bit = (read_u32(&raw, 1024 + 0x60) & 0x80) != 0;
            let desc_size = if is_64bit {
                usize::from(read_u16(&raw, 1024 + 0xFE))
            } else {
                32
            };
            let g = ((sym_ino - 1) / inodes_per_group) as usize;
            let idx = ((sym_ino - 1) % inodes_per_group) as usize;
            let bgd_off = 4096 + g * desc_size;
            let it_lo = u64::from(read_u32(&raw, bgd_off + 0x08));
            let it_hi = if is_64bit {
                u64::from(read_u32(&raw, bgd_off + 0x28))
            } else {
                0
            };
            let ino_off = (((it_hi << 32) | it_lo) as usize) * 4096 + idx * inode_size;
            raw[ino_off + 0x04..ino_off + 0x08].copy_from_slice(&0u32.to_le_bytes()); // i_size_lo = 0
            raw[ino_off + 0x6C..ino_off + 0x70].copy_from_slice(&1u32.to_le_bytes()); // i_size_hi = 1 (4 GiB)

            let sym_img = tmp.path().join("big_sym_4gib.ext4");
            fs::write(&sym_img, &raw).unwrap();
            let vol = bytes_to_vol(&raw);

            // Confirm `ext4-view` itself sees `md.len() == 4 GiB` via `symlink_metadata`, proving
            // the failure is our `MAX_EXT4_SYMLINK_BYTES` guard and NOT an unrelated parse error.
            let raw_fs = vol.open_ext4().unwrap();
            let raw_md = raw_fs.symlink_metadata("/big_sym").unwrap();
            assert!(raw_md.is_symlink());
            assert_eq!(raw_md.len(), 1u64 << 32);

            assert!(matches!(
                vol.stat("big_sym"),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("symlink target length")
            ));
            assert!(matches!(
                vol.list_dir("", false),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("symlink target length")
            ));
            assert!(matches!(
                vol.read_file("big_sym"),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("symlink target length")
            ));
            assert!(matches!(
                read_file_from_ext4(&sym_img, "big_sym"),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("symlink target length")
            ));
            assert!(matches!(
                read_file_from_ext4_reader(Box::new(raw), "big_sym"),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("symlink target length")
            ));
            let mut tx = store.begin(&ws, &main, Provenance::system()).unwrap();
            assert!(matches!(
                replay_ext4_delta_to_tx(&base_tree, &sym_img, &policy, &mut tx),
                Err(KelsonError::InvalidArgument(ref s)) if s.contains("target length")
            ));
        }
    }
}
