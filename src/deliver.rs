//! Delivery of the finished artifact to local targets: copy to every local
//! target atomically (`.part` -> fsync -> no-overwrite rename), refusing to
//! overwrite an archive that already exists. S3-compatible delivery lives in
//! `s3.rs`.

use std::fs;
use std::mem::DropGuard;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use time::OffsetDateTime;

use crate::{RetentionPeriod, archive_stamp, should_delete};

/// Copy the finished artifact to every local target, atomically per target
/// (`.part` -> no-overwrite rename), returning one outcome per target:
/// `Ok(dest)` for a delivered copy, `Err(reason)` for a failed one. The
/// per-target existence check is the fast race guard; the rename itself
/// refuses to overwrite (on Linux, atomically), so two same-second runs
/// cannot silently clobber each other; `run` aggregates the outcomes.
pub(crate) fn deliver(
    final_path: &Path,
    file_name: &str,
    targets: &[PathBuf],
) -> Vec<Result<PathBuf, String>> {
    let mut outcomes: Vec<Result<PathBuf, String>> = Vec::new();
    for target in targets {
        let dest = target.join(file_name);
        // Between the pre-check in `run()` and the copy a concurrent run
        // could place the file; refuse to silently overwrite it.
        if dest.exists() {
            outcomes.push(Err(format!(
                "{}: {file_name} already exists",
                target.display()
            )));
            continue;
        }
        // A per-process part name: two concurrent runs delivering to the same
        // directory must never share a `.part` file, or one could rename
        // the other's half-written copy under the final name.
        let part = target.join(format!("{file_name}.part.{}", std::process::id()));
        match deliver_one(final_path, &part, &dest) {
            Ok(()) => outcomes.push(Ok(dest)),
            Err(err) => outcomes.push(Err(format!("{}: {err:#}", target.display()))),
        }
    }
    outcomes
}

/// One delivery: `fs::copy` over a unique `.part.<pid>` name, tighten to
/// 0600, fsync, then atomic rename (with a best-effort directory fsync), so
/// the destination never shows a partial file, the delivered archive is
/// never group/world readable, and a stale `.part` from a crashed run is
/// overwritten, not mixed.
fn deliver_one(final_path: &Path, part: &Path, dest: &Path) -> Result<()> {
    // The guard removes the half-written part on every exit path (including
    // `?` and panic); on success the rename already took it.
    let part = DropGuard::new(part.to_path_buf(), |part| {
        let _ = fs::remove_file(&part);
    });

    fs::copy(final_path, &*part).with_context(|| format!("copy artifact to {}", part.display()))?;
    // The artifact can hold plaintext secrets (`--encryption-type none`):
    // make the delivered copy owner-only here as well, whatever the
    // scratch artifact's mode or the target's umask says.
    fs::set_permissions(&*part, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("set permissions on {}", part.display()))?;
    // Make sure the copy is on disk before it becomes visible under the
    // final name; otherwise a crash right after the rename could leave
    // an empty or partial file under the target's name.
    fs::File::open(&*part)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("fsync {}", part.display()))?;
    match rename_noreplace(&part, dest) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            // The existence pre-check passed, then a concurrent run placed
            // the file: fail this target instead of overwriting. The
            // DropGuard above removes our half of the race.
            bail!(
                "{} already exists; refusing to overwrite (a concurrent \
                 run delivered it first)",
                dest.display()
            );
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("rename {} -> {}", part.display(), dest.display()));
        }
    }
    // Persist the directory entry created by the rename. Some file
    // systems (FUSE mounts, some network/NAS file systems, tmpfs)
    // return EINVAL or ENOTSUP for a directory fsync; the archive
    // itself is already durable, so degrade to a warning instead of
    // failing the target on data that is already in place.
    if let Some(dir) = dest.parent()
        && let Err(e) = fs::File::open(dir).and_then(|d| d.sync_all())
    {
        eprintln!(
            "warning: could not fsync target directory {} ({e}); \
             the archive itself was already fsynced",
            dir.display()
        );
    }
    Ok(())
}

/// Place `part` at `dest` without overwriting an existing `dest`. On Linux
/// this is `renameat2(RENAME_NOREPLACE)`: the rename fails with `EEXIST`
/// when `dest` appeared between the existence pre-check and here, closing
/// the same-second race a plain `fs::rename` (which overwrites) leaves
/// open. Other Unixes keep the plain rename; the release matrix is Linux.
#[cfg(target_os = "linux")]
fn rename_noreplace(part: &Path, dest: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_part = CString::new(part.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("path contains a NUL byte"))?;
    let c_dest = CString::new(dest.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("path contains a NUL byte"))?;
    // SAFETY: both CStrings are NUL-terminated and outlive the call;
    // `AT_FDCWD` resolves both paths against the process's working
    // directory, which is what `Path` means here.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            c_part.as_ptr(),
            libc::AT_FDCWD,
            c_dest.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn rename_noreplace(part: &Path, dest: &Path) -> std::io::Result<()> {
    fs::rename(part, dest)
}

/// Best-effort retention cleanup for one local target: delete this run's own
/// archives (`<name>-<UTC stamp>.tgz[.gpg]`) whose stamp is older than
/// `period`. A failure here must never break a successful backup, so this
/// returns `()` and reports problems on stderr, then keeps going — a single
/// unreadable entry cannot stop the cleanup of the rest.
pub(crate) fn cleanup_retention(
    dir: &Path,
    name: &str,
    own_stamp: &str,
    now: OffsetDateTime,
    period: &RetentionPeriod,
) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!(
                "retention: cannot read target {} for cleanup ({err}); leaving it unchanged",
                dir.display()
            );
            return;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else {
            eprintln!(
                "retention: cannot read an entry in {}; skipping it",
                dir.display()
            );
            continue;
        };
        let file_name = entry.file_name().to_string_lossy().into_owned();
        // Only regular files can be archives; skip subdirectories and other
        // types (a symlink is not a file, so it is skipped too).
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let Some(stamp) = archive_stamp(&file_name, name) else {
            continue;
        };
        if !should_delete(own_stamp, &stamp, &now, period) {
            continue;
        }
        let path = entry.path();
        if let Err(err) = fs::remove_file(&path) {
            eprintln!(
                "retention: warning: cannot remove {} ({err}); keeping it",
                path.display()
            );
            continue;
        }
        eprintln!("retention: removed {}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_delivery_failure_names_targets_and_keeps_successes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // `a` is a real directory; `b` is a regular file, so copying into it
        // fails at delivery time while the existence pre-checks (which only
        // stat) still pass.
        let a = root.join("a");
        fs::create_dir_all(&a).unwrap();
        let b = root.join("b");
        fs::write(&b, b"not a directory").unwrap();

        let artifact = root.join("art.tgz");
        fs::write(&artifact, b"payload").unwrap();

        let outcomes = deliver(&artifact, "art.tgz", &[a.clone(), b.clone()]);
        // The independent good target is still delivered.
        assert!(
            outcomes[0].is_ok(),
            "the independent good target is still delivered"
        );
        assert_eq!(fs::read(a.join("art.tgz")).unwrap(), b"payload");
        let err = outcomes[1].as_ref().unwrap_err();
        assert!(
            err.contains(&b.display().to_string()),
            "the failing target must be named: {err}"
        );
    }

    #[test]
    fn existing_name_fails_only_its_own_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let a = root.join("a");
        let b = root.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();

        let artifact = root.join("art.tgz");
        fs::write(&artifact, b"payload").unwrap();
        // `b` already holds this run's file name: only `b` fails, `a` is
        // still delivered.
        fs::write(b.join("art.tgz"), b"old").unwrap();

        let outcomes = deliver(&artifact, "art.tgz", &[a.clone(), b.clone()]);
        assert!(
            outcomes[0].is_ok(),
            "a same-name collision in one target must not stop the others"
        );
        assert_eq!(fs::read(a.join("art.tgz")).unwrap(), b"payload");
        let err = outcomes[1].as_ref().unwrap_err();
        assert!(
            err.contains("already exists"),
            "the collision must be named per target: {err}"
        );
    }

    #[test]
    fn delivered_copy_is_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let target = root.join("a");
        fs::create_dir_all(&target).unwrap();

        // A deliberately world-readable artifact: delivery must tighten the
        // copy to 0600 whatever the source mode (or umask) says.
        let artifact = root.join("art.tgz");
        fs::write(&artifact, b"payload").unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o666)).unwrap();

        let outcomes = deliver(&artifact, "art.tgz", std::slice::from_ref(&target));
        assert!(outcomes[0].is_ok(), "{:?}", outcomes[0]);
        let mode = fs::metadata(target.join("art.tgz"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_noreplace_moves_when_the_target_is_free() {
        let tmp = tempfile::tempdir().unwrap();
        let part = tmp.path().join("part");
        let dest = tmp.path().join("dest");
        fs::write(&part, b"new").unwrap();

        rename_noreplace(&part, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!part.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_noreplace_refuses_an_existing_target() {
        let tmp = tempfile::tempdir().unwrap();
        let part = tmp.path().join("part");
        let dest = tmp.path().join("dest");
        fs::write(&part, b"new").unwrap();
        fs::write(&dest, b"existing").unwrap();

        let err = rename_noreplace(&part, &dest).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
        // The existing file is untouched, and the part survives for the
        // caller's DropGuard to clean up.
        assert_eq!(fs::read(&dest).unwrap(), b"existing");
        assert!(part.exists());
    }
}
