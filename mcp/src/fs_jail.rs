//! Strict read-only workspace confinement (`WorkspaceJail`) with root-relative dotfile
//! gating (permitting `.github`), `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` + `(dev, ino)`
//! TOCTOU + `renameSync` retry protection, and oracle-safe startup-pinned `--allow-ban-file`.

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use crate::sanitize::{
    contains_unexpanded_template, is_disallowed_char, looks_like_raw_secret,
    sanitize_untrusted_text,
};

#[derive(Debug, Clone)]
struct PinnedBanFile {
    canon_parent: PathBuf,
    raw_abs_parent: Option<PathBuf>,
    leaf_name: std::ffi::OsString,
    #[cfg(unix)]
    parent_dev_ino: (u64, u64),
}

#[derive(Debug, Clone)]
pub struct WorkspaceJail {
    canon_root: PathBuf,
    raw_abs_root: Option<PathBuf>,
    display_name: String,
    pinned_ban_files: Vec<PinnedBanFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JailError {
    InvalidPath(String),
    OutsideRoot(String),
    SymlinkRejected(String),
    NotFound(String),
    SecretInArg,
}

impl JailError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "INVALID_PARAMS",
            Self::OutsideRoot(_) => "PATH_OUTSIDE_ROOT",
            Self::SymlinkRejected(_) => "SYMLINK_REJECTED",
            Self::NotFound(_) => "NOT_FOUND",
            Self::SecretInArg => "SECRET_IN_ARG",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::InvalidPath(m)
            | Self::OutsideRoot(m)
            | Self::SymlinkRejected(m)
            | Self::NotFound(m) => m,
            Self::SecretInArg => {
                "Refusing raw cryptographic key or secret material in MCP arguments."
            }
        }
    }
}

fn normalize_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            let candidate = format!(r"\\{unc}");
            if candidate.len() < 248 {
                return PathBuf::from(candidate);
            }
        } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if stripped.len() < 248 {
                return PathBuf::from(stripped);
            }
        }
    }
    path.to_path_buf()
}

fn is_windows_reserved_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return true;
    }
    if let Some(rest) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    {
        return matches!(rest, "¹" | "²" | "³");
    }
    false
}

fn check_no_hidden_rel_components(rel: &Path) -> Result<(), JailError> {
    let rel_normals: Vec<_> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    for (idx, part) in rel_normals.iter().enumerate() {
        let s = part.to_string_lossy();
        let allowed_root_github = idx == 0 && s == ".github";
        if s.starts_with('.') && !allowed_root_github {
            return Err(JailError::InvalidPath(
                "refusing hidden dotfiles or dot-directories (e.g. .env, .git, .ssh)".into(),
            ));
        }
    }
    Ok(())
}

impl WorkspaceJail {
    pub fn new(root: &Path, allow_ban_files: &[PathBuf]) -> Result<Self, String> {
        let raw_s = root.to_string_lossy();
        if raw_s.trim().is_empty() || raw_s.contains('\0') {
            return Err("workspace --root must be a valid non-empty directory path".into());
        }
        if contains_unexpanded_template(&raw_s) {
            return Err(
                "workspace --root contains an unexpanded template placeholder; pass a concrete directory path"
                    .into(),
            );
        }
        let lmeta = fs::symlink_metadata(root)
            .map_err(|e| format!("workspace --root '{}' is inaccessible: {e}", root.display()))?;
        if lmeta.file_type().is_symlink() {
            return Err(format!(
                "workspace --root '{}' must be a real directory, not a symlink",
                root.display()
            ));
        }
        if !lmeta.is_dir() {
            return Err(format!(
                "workspace --root '{}' must be a directory",
                root.display()
            ));
        }
        let canon_root = normalize_verbatim(
            &fs::canonicalize(root)
                .map_err(|e| format!("canonicalize --root '{}' failed: {e}", root.display()))?,
        );
        if canon_root.parent().is_none() {
            return Err(
                "refusing filesystem root as MCP workspace; pass a project directory via `--root <DIR>`".into(),
            );
        }
        let raw_abs_root = if root.is_absolute() {
            let norm = normalize_verbatim(root);
            (norm != canon_root).then_some(norm)
        } else {
            std::env::current_dir().ok().and_then(|cwd| {
                let joined = normalize_verbatim(&cwd.join(root));
                (joined != canon_root).then_some(joined)
            })
        };
        let raw_display = canon_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace");
        let clean_display = sanitize_untrusted_text(raw_display, 64);
        let display_name = if clean_display.is_empty() {
            "workspace".to_string()
        } else {
            clean_display
        };

        let mut pinned_ban_files = Vec::with_capacity(allow_ban_files.len());
        for bf in allow_ban_files {
            let bf_str = bf.to_string_lossy();
            if bf_str.trim().is_empty()
                || bf_str.contains('\0')
                || contains_unexpanded_template(&bf_str)
            {
                return Err("--allow-ban-file must be a concrete non-empty absolute path".into());
            }
            if !bf.is_absolute() {
                return Err(format!(
                    "--allow-ban-file '{}' must be an absolute path",
                    bf.display()
                ));
            }
            if bf.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err("--allow-ban-file must not contain '..' components".into());
            }
            let Some(parent) = bf.parent() else {
                return Err("--allow-ban-file must have a parent directory".into());
            };
            let Some(leaf_name) = bf.file_name() else {
                return Err("--allow-ban-file must name a file".into());
            };
            let pmeta = fs::symlink_metadata(parent).map_err(|e| {
                format!(
                    "--allow-ban-file parent '{}' is inaccessible: {e}",
                    parent.display()
                )
            })?;
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(format!(
                    "--allow-ban-file parent '{}' must be a real non-symlink directory",
                    parent.display()
                ));
            }
            let canon_parent = normalize_verbatim(&fs::canonicalize(parent).map_err(|e| {
                format!(
                    "canonicalize --allow-ban-file parent '{}' failed: {e}",
                    parent.display()
                )
            })?);
            let norm_raw_parent = normalize_verbatim(parent);
            let raw_abs_parent = (norm_raw_parent != canon_parent).then_some(norm_raw_parent);

            // Allow non-existent leaf at startup (daemon may not have flushed bans.json yet);
            // if the leaf already exists, reject symlinks and non-regular files up front.
            let candidate = canon_parent.join(leaf_name);
            match fs::symlink_metadata(&candidate) {
                Ok(bmeta) => {
                    if bmeta.file_type().is_symlink() || !bmeta.is_file() {
                        return Err(format!(
                            "--allow-ban-file '{}' must be a regular non-symlink file",
                            bf.display()
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "--allow-ban-file '{}' inaccessible: {e}",
                        bf.display()
                    ));
                }
            }
            #[cfg(unix)]
            let parent_dev_ino = {
                let cp_meta = fs::symlink_metadata(&canon_parent)
                    .map_err(|e| format!("stat pinned parent failed: {e}"))?;
                (cp_meta.dev(), cp_meta.ino())
            };

            pinned_ban_files.push(PinnedBanFile {
                canon_parent,
                raw_abs_parent,
                leaf_name: leaf_name.to_os_string(),
                #[cfg(unix)]
                parent_dev_ino,
            });
        }

        Ok(Self {
            canon_root,
            raw_abs_root,
            display_name,
            pinned_ban_files,
        })
    }

    pub fn root(&self) -> &Path {
        &self.canon_root
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn relative_posix(&self, path: &Path) -> String {
        let norm = normalize_verbatim(path);
        if let Ok(rel) = norm.strip_prefix(&self.canon_root) {
            let s = rel.to_string_lossy().replace('\\', "/");
            if s.is_empty() {
                ".".to_string()
            } else {
                s
            }
        } else {
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into())
        }
    }

    fn validate_raw(&self, raw: &str) -> Result<PathBuf, JailError> {
        if looks_like_raw_secret(raw) {
            return Err(JailError::SecretInArg);
        }
        if raw.is_empty()
            || raw.len() > 4096
            || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            || raw.chars().any(is_disallowed_char)
        {
            return Err(JailError::InvalidPath(
                "path must be non-empty, <= 4096 bytes, and contain no control/bidi/NUL characters"
                    .into(),
            ));
        }
        if contains_unexpanded_template(raw) {
            return Err(JailError::InvalidPath(
                "path contains an unexpanded template variable; pass a concrete workspace-relative path".into(),
            ));
        }
        let p = Path::new(raw);
        for comp in p.components() {
            match comp {
                Component::ParentDir => {
                    return Err(JailError::OutsideRoot(format!(
                        "parent traversal ('..') is forbidden; paths must stay inside workspace '{}'",
                        self.display_name
                    )));
                }
                Component::Normal(part) => {
                    let s = part.to_string_lossy();
                    if is_windows_reserved_name(&s) {
                        return Err(JailError::InvalidPath(
                            "path contains a reserved device filename".into(),
                        ));
                    }
                    #[cfg(windows)]
                    if s.contains(':') {
                        return Err(JailError::InvalidPath(
                            "alternate data streams (':') are forbidden in workspace paths".into(),
                        ));
                    }
                }
                _ => {}
            }
        }
        let candidate = if p.is_absolute() {
            let norm = normalize_verbatim(p);
            if norm.starts_with(&self.canon_root) {
                norm
            } else if let Some(ref raw_abs) = self.raw_abs_root {
                if let Ok(rel) = norm.strip_prefix(raw_abs) {
                    self.canon_root.join(rel)
                } else {
                    norm
                }
            } else {
                norm
            }
        } else {
            self.canon_root.join(p)
        };
        let rel = candidate.strip_prefix(&self.canon_root).map_err(|_| {
            JailError::OutsideRoot(format!(
                "path is outside workspace '{}' (restart with `--root <DIR>`)",
                self.display_name
            ))
        })?;
        check_no_hidden_rel_components(rel)?;
        Ok(candidate)
    }

    fn check_no_symlinks_under_root(&self, target: &Path) -> Result<(), JailError> {
        let rel = target.strip_prefix(&self.canon_root).map_err(|_| {
            JailError::OutsideRoot(format!(
                "path is outside workspace '{}' (restart with `--root <DIR>`)",
                self.display_name
            ))
        })?;
        let mut cur = self.canon_root.clone();
        for comp in rel.components() {
            if let Component::Normal(part) = comp {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(JailError::SymlinkRejected(
                            "symlinks are rejected inside MCP workspace paths".into(),
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(_) => {
                        return Err(JailError::InvalidPath(
                            "cannot inspect workspace path component".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn resolve_existing(&self, raw: &str) -> Result<(PathBuf, String), JailError> {
        let candidate = self.validate_raw(raw)?;
        self.check_no_symlinks_under_root(&candidate)?;

        let lmeta = fs::symlink_metadata(&candidate).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                JailError::NotFound("target path does not exist inside workspace".into())
            } else {
                JailError::InvalidPath("cannot access target path".into())
            }
        })?;
        if lmeta.file_type().is_symlink() {
            return Err(JailError::SymlinkRejected(
                "symlinks are rejected inside MCP workspace paths".into(),
            ));
        }
        if !lmeta.is_file() && !lmeta.is_dir() {
            return Err(JailError::InvalidPath(
                "target path must be a regular file or directory (FIFOs/sockets/devices rejected)"
                    .into(),
            ));
        }
        let canon = normalize_verbatim(
            &fs::canonicalize(&candidate)
                .map_err(|_| JailError::InvalidPath("failed to resolve target path".into()))?,
        );
        let canon_rel = canon.strip_prefix(&self.canon_root).map_err(|_| {
            JailError::OutsideRoot(format!(
                "path resolves outside workspace '{}'",
                self.display_name
            ))
        })?;
        // Re-check canonical relative components (blocks Windows 8.3 short-name aliases like
        // `GIT~1` or `ENV~1` resolving to hidden dot-directories/dotfiles).
        check_no_hidden_rel_components(canon_rel)?;
        let rel = self.relative_posix(&canon);
        Ok((canon, rel))
    }

    fn match_pinned_ban_file(&self, p: &Path) -> Option<&PinnedBanFile> {
        let parent = normalize_verbatim(p.parent()?);
        let leaf = p.file_name()?;
        self.pinned_ban_files.iter().find(|pin| {
            pin.leaf_name == leaf
                && (pin.canon_parent == parent
                    || pin.raw_abs_parent.as_deref() == Some(parent.as_path()))
        })
    }

    fn verify_pinned_parent(pin: &PinnedBanFile) -> Result<(), JailError> {
        let pmeta = fs::symlink_metadata(&pin.canon_parent).map_err(|_| {
            JailError::InvalidPath("pinned ban-file parent directory is inaccessible".into())
        })?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(JailError::SymlinkRejected(
                "pinned ban-file parent directory is no longer a real directory".into(),
            ));
        }
        let re_canon = normalize_verbatim(&fs::canonicalize(&pin.canon_parent).map_err(|_| {
            JailError::InvalidPath(
                "pinned ban-file parent directory cannot be canonicalized".into(),
            )
        })?);
        if re_canon != pin.canon_parent {
            return Err(JailError::SymlinkRejected(
                "pinned ban-file parent ancestor changed since server startup".into(),
            ));
        }
        #[cfg(unix)]
        if (pmeta.dev(), pmeta.ino()) != pin.parent_dev_ino {
            return Err(JailError::SymlinkRejected(
                "pinned ban-file parent directory changed since server startup".into(),
            ));
        }
        Ok(())
    }

    /// Resolve a `bans.json` file: either matching an exact startup-pinned `--allow-ban-file`
    /// (checked BEFORE any leaf `stat` to eliminate host path oracles!) OR strictly inside `--root`.
    pub fn resolve_ban_file(&self, raw: &str) -> Result<(PathBuf, String), JailError> {
        if looks_like_raw_secret(raw) {
            return Err(JailError::SecretInArg);
        }
        if raw.is_empty()
            || raw.len() > 4096
            || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            || raw.chars().any(is_disallowed_char)
        {
            return Err(JailError::InvalidPath(
                "ban file path must be valid non-empty UTF-8 without control/bidi characters"
                    .into(),
            ));
        }
        if contains_unexpanded_template(raw) {
            return Err(JailError::InvalidPath(
                "ban file path contains an unexpanded template variable".into(),
            ));
        }
        let p = Path::new(raw);
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(JailError::OutsideRoot(format!(
                "parent traversal ('..') is forbidden; paths must stay inside workspace '{}'",
                self.display_name
            )));
        }

        if p.is_absolute() {
            if let Some(pin) = self.match_pinned_ban_file(p) {
                Self::verify_pinned_parent(pin)?;
                let target = pin.canon_parent.join(&pin.leaf_name);
                let lmeta = fs::symlink_metadata(&target).map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        JailError::NotFound(
                            "pinned ban file does not exist yet (daemon has not flushed bans.json)"
                                .into(),
                        )
                    } else {
                        JailError::InvalidPath("cannot access pinned ban file".into())
                    }
                })?;
                if lmeta.file_type().is_symlink() {
                    return Err(JailError::SymlinkRejected(
                        "ban file must not be a symlink".into(),
                    ));
                }
                if !lmeta.is_file() {
                    return Err(JailError::InvalidPath(
                        "ban file must be a regular file".into(),
                    ));
                }
                let label = pin.leaf_name.to_string_lossy().to_string();
                return Ok((target, label));
            }
        }

        let (canon, rel) = self.resolve_existing(raw)?;
        let meta = fs::symlink_metadata(&canon)
            .map_err(|_| JailError::InvalidPath("cannot stat ban file".into()))?;
        if !meta.is_file() {
            return Err(JailError::InvalidPath(
                "ban file must be a regular file".into(),
            ));
        }
        Ok((canon, rel))
    }

    /// Re-verify post-open that the target's parent directory has not been swapped to a symlink
    /// escaping `--root` or altering a pinned `--allow-ban-file` parent.
    pub fn verify_post_open_parent(&self, path: &Path) -> Result<(), String> {
        if let Some(pin) = self.match_pinned_ban_file(path) {
            Self::verify_pinned_parent(pin).map_err(|e| e.message().to_string())?;
            #[cfg(not(unix))]
            {
                let lmeta = fs::symlink_metadata(path)
                    .map_err(|_| "cannot re-verify pinned ban file metadata".to_string())?;
                if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                    return Err("pinned ban file became a symlink or non-regular file".into());
                }
            }
            return Ok(());
        }
        self.check_no_symlinks_under_root(path)
            .map_err(|e| e.message().to_string())?;
        let parent = path.parent().unwrap_or(&self.canon_root);
        let canon_parent = normalize_verbatim(
            &fs::canonicalize(parent)
                .map_err(|_| "cannot verify file parent directory".to_string())?,
        );
        if !canon_parent.starts_with(&self.canon_root) {
            return Err("file parent escaped workspace root".into());
        }
        Ok(())
    }

    /// Read a confined regular file (with `renameSync` retry + post-open parent verification).
    pub fn read_regular_file_confined(
        &self,
        path: &Path,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, fs::Metadata), String> {
        let res = read_regular_file_bounded(path, max_bytes)?;
        self.verify_post_open_parent(path)?;
        Ok(res)
    }
}

/// Non-blocking, non-symlink regular-file reader with `(dev, ino)` TOCTOU verification,
/// 4-attempt retry with short backoff across atomic `renameSync` file rotations, and strict hard byte cap.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<(Vec<u8>, fs::Metadata), String> {
    const BACKOFF_MS: [u64; 4] = [5, 15, 30, 0];
    let mut last_race_err = None;
    for (attempt, &sleep_ms) in BACKOFF_MS.iter().enumerate() {
        let pre = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                last_race_err = Some("file rotated during stat".to_string());
                if attempt + 1 < BACKOFF_MS.len() {
                    std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
                    continue;
                }
                return Err(format!("stat failed: {e}"));
            }
            #[cfg(windows)]
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                last_race_err = Some("file locked during atomic rename".to_string());
                if attempt + 1 < BACKOFF_MS.len() {
                    std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
                    continue;
                }
                return Err(format!("stat failed: {e}"));
            }
            Err(e) => return Err(format!("stat failed: {e}")),
        };
        if pre.file_type().is_symlink() {
            return Err("refusing symlink file".into());
        }
        if !pre.is_file() {
            return Err("path is not a regular file (FIFOs/sockets/devices rejected)".into());
        }
        if pre.len() > max_bytes {
            return Err(format!("file exceeds {max_bytes} byte safety cap"));
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);

        let file: File = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                last_race_err = Some("file rotated during open".to_string());
                if attempt + 1 < BACKOFF_MS.len() {
                    std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
                }
                continue;
            }
            #[cfg(windows)]
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                last_race_err = Some("file locked during open".to_string());
                if attempt + 1 < BACKOFF_MS.len() {
                    std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
                }
                continue;
            }
            Err(e) => return Err(format!("open failed: {e}")),
        };
        let meta = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
        if !meta.is_file() {
            return Err("opened descriptor is not a regular file".into());
        }
        #[cfg(unix)]
        if meta.dev() != pre.dev() || meta.ino() != pre.ino() {
            last_race_err = Some("file changed concurrently during open".to_string());
            if attempt + 1 < BACKOFF_MS.len() {
                std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
            }
            continue;
        }
        if meta.len() > max_bytes {
            return Err(format!("file exceeds {max_bytes} byte safety cap"));
        }

        let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("read failed: {e}"))?;
        if (buf.len() as u64) > max_bytes {
            return Err(format!("file exceeds {max_bytes} byte safety cap"));
        }
        return Ok((buf, meta));
    }
    Err(last_race_err.unwrap_or_else(|| "file changed concurrently during open".into()))
}
