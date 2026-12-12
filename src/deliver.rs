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
/// this is the `renameat2(RENAME_NOREPLACE)` syscall: the rename fails
/// with `EEXIST` when `dest` appeared between the existence pre-check and
/// here, closing the same-second race a plain `fs::rename` (which
/// overwrites) leaves open. Invoked as a raw syscall, not through
/// `libc::renameat2`: musl provides no such C wrapper, so the libc crate
/// declaration would compile but fail to link on the musl release
/// targets. Other Unixes keep the plain rename; the release matrix is
/// Linux.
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
    // directory, which is what `Path` means here. `SYS_renameat2` is
    // defined by the libc crate for every Linux architecture.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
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
/// `period`, and sweep `.part.<pid>` files whose owner process is gone
/// (debris of a run killed mid-delivery, which `DropGuard` cannot clean
/// up). A failure here must never break a successful backup, so this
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
        // A `.part.<pid>` file whose owner process is gone is debris of a
        // run killed between copy and rename — the DropGuard cannot run
        // under SIGKILL. Sweep it regardless of the retention period; a
        // part with a live pid (even a reused one) is always kept.
        if let Some(pid) = orphan_part_pid(&file_name) {
            if process_alive(pid) {
                continue;
            }
            let path = entry.path();
            if let Err(err) = fs::remove_file(&path) {
                eprintln!(
                    "retention: warning: cannot remove orphaned part {} ({err}); \
                     keeping it",
                    path.display()
                );
                continue;
            }
            eprintln!("retention: removed orphaned part {}", path.display());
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

/// The pid encoded in a `<name>.part.<pid>` file name, when it has exactly
/// that shape: a non-empty prefix, `.part.`, and nothing but ASCII digits
/// after. Anything else is not a delivery part and is left alone.
fn orphan_part_pid(file_name: &str) -> Option<u32> {
    let (head, pid) = file_name.rsplit_once(".part.")?;
    if head.is_empty() || pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// True when `pid` names a live process: `kill(pid, 0)` succeeds for a live
/// process and fails with EPERM for a live one we may not signal; only
/// ESRCH (no such process) means the delivering run is really gone. A pid
/// outside the `pid_t` range cannot name a process either. Never sweep
/// what cannot be proven orphaned — a reused pid counts as alive.
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 delivers nothing; the call only probes for a
    // process. The pid is a plain integer — no pointer or memory is
    // involved.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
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

    #[test]
    fn orphan_part_pid_recognizes_only_the_part_shape() {
        assert_eq!(orphan_part_pid("vault-2026.tgz.part.123"), Some(123));
        assert_eq!(
            orphan_part_pid("vault-2026.tgz.gpg.part.999999"),
            Some(999999)
        );
        // No prefix, no pid, non-digits, extra separators, plain archives:
        // none of these are delivery parts.
        assert_eq!(orphan_part_pid(".part.1"), None);
        assert_eq!(orphan_part_pid("x.part."), None);
        assert_eq!(orphan_part_pid("x.part.12x"), None);
        assert_eq!(orphan_part_pid("x.part.1.2"), None);
        assert_eq!(orphan_part_pid("vault-2026.tgz"), None);
    }

    #[test]
    fn cleanup_sweeps_only_parts_of_dead_owners() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        // A part whose owner pid is beyond the pid_t range: no process can
        // carry it, so it is debris of a killed run — swept even under
        // `unlimited` retention (the sweep is independent of the period).
        let orphan = dir.join("vault-x.tgz.part.4294967295");
        fs::write(&orphan, b"half-written").unwrap();
        // A part owned by *this* (live) process must survive: it may be a
        // concurrent run's in-flight copy.
        let live = dir.join(format!("vault-x.tgz.part.{}", std::process::id()));
        fs::write(&live, b"in-flight").unwrap();

        cleanup_retention(
            dir,
            "vault",
            "2026-12-13T00:00:00Z",
            OffsetDateTime::from_unix_timestamp(0).unwrap(),
            &RetentionPeriod::Unlimited,
        );

        assert!(!orphan.exists(), "a dead owner's part must be swept");
        assert!(live.exists(), "a live owner's part must be kept");
    }
}
