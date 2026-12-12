//! Packaging and compression: turn the database snapshot and the rest of the
//! source directory into the final `.tgz`.
//!
//! `tar::Builder<W>` only requires `W: Write` (headers are written in order
//! and sizes are known up front, so no seeking is needed), which lets the tar
//! stream straight into a gzip writer: one pass, no uncompressed scratch
//! file. All artifacts (`.part`, final `.tgz`) live in the working directory
//! passed in — the caller runs this in a scratch directory and copies the
//! finished archive to the targets itself.

use std::fs;
use std::mem::DropGuard;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::Builder;

use crate::DB_FILENAME;
use crate::files;

/// Produce `<archive_name>` in the working directory `workdir`: tar
/// (snapshot entry + `source` contents) gzipped to `.part` -> atomic rename.
pub fn create(
    workdir: &Path,
    archive_name: &str,
    snapshot: &Path,
    source: &Path,
) -> Result<PathBuf> {
    let final_path = workdir.join(archive_name);
    // The guard removes the half-written part on every exit path (including
    // `?` and panic); on success the rename already took it.
    let part = DropGuard::new(workdir.join(format!("{archive_name}.part")), |part| {
        let _ = fs::remove_file(&part);
    });

    // The snapshot is stat'ed once: its size, ownership and mtime all
    // feed the entry's header (the mtime so a restored db.sqlite3 keeps
    // its backup time).
    let snap_meta =
        fs::metadata(snapshot).with_context(|| format!("stat snapshot {}", snapshot.display()))?;
    let snap_len = snap_meta.len();

    let part_file =
        fs::File::create(&*part).with_context(|| format!("create {}", part.display()))?;
    // With `--encryption-type none` the archive holds plaintext secrets
    // (`rsa_key.pem`, `config.json` credentials, the database): create it
    // owner-only instead of leaving it to the process umask — `fs::copy`
    // carries the mode over, so the delivered copy stays 0600 too.
    part_file
        .set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("set permissions on {}", part.display()))?;
    let encoder = GzEncoder::new(part_file, Compression::default());
    let mut builder = Builder::new(encoder);

    // The `db.sqlite3` entry is the snapshot, so the archive is consistent
    // on its own; the data directory's contents sit directly at the archive
    // root.
    {
        // The entry's mode comes from the source database, not from the
        // snapshot (whose permissions are a scratch artifact): a vaultwarden
        // database is typically 0600, and the archive must preserve that.
        // Fall back to 0644 when the source cannot be stat'ed.
        let db_mode = fs::metadata(source.join(DB_FILENAME))
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o644);
        let mut snap_file = fs::File::open(snapshot)
            .with_context(|| format!("open snapshot {}", snapshot.display()))?;
        let mut header = tar::Header::new_ustar();
        header.set_size(snap_len);
        header.set_mode(db_mode);
        // Same ownership convention as the file entries: the snapshot's
        // uid/gid are recorded so a root restore reproduces them.
        header.set_uid(u64::from(snap_meta.uid()));
        header.set_gid(u64::from(snap_meta.gid()));
        header.set_mtime(files::mtime_of(&snap_meta, snapshot)?);
        builder
            .append_data(&mut header, DB_FILENAME, &mut snap_file)
            .with_context(|| format!("append {DB_FILENAME} to archive"))?;
    }

    files::write(&mut builder, source, DB_FILENAME)?;

    // Close the tar stream first (writes the end-of-archive block), then the
    // gzip trailer.
    let encoder = builder
        .into_inner()
        .with_context(|| "finalize tar stream")?;
    encoder
        .finish()
        .with_context(|| format!("write gzip trailer to {}", part.display()))?;

    // Atomic publish: the final name appears only once fully written.
    fs::rename(&*part, &final_path)
        .with_context(|| format!("rename {} -> {}", part.display(), final_path.display()))?;

    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn snapshot_entry_preserves_snapshot_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path();
        let snap = work.join("snap.db");
        fs::write(&snap, b"snapshot payload").unwrap();
        // Pin a recognizable mtime: far from the epoch and from "now", so the
        // header value can only come from the snapshot, not from happenstance.
        let want = 1_700_000_000u64;
        let fh = fs::OpenOptions::new().write(true).open(&snap).unwrap();
        fh.set_modified(UNIX_EPOCH + Duration::from_secs(want))
            .unwrap();
        drop(fh);

        let src = work.join("src");
        fs::create_dir(&src).unwrap();
        let final_path = create(work, "vault.tgz", &snap, &src).unwrap();

        let bytes = fs::read(&final_path).unwrap();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_end(&mut decoded)
            .unwrap();
        let mut archive = tar::Archive::new(&decoded[..]);
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.path().unwrap().to_string_lossy(), "db.sqlite3");
        // The header reflects the snapshot file's own metadata: ownership and
        // mtime are recorded, not zeroed.
        let snap_meta = fs::metadata(&snap).unwrap();
        assert_eq!(entry.header().uid().unwrap(), u64::from(snap_meta.uid()));
        assert_eq!(entry.header().gid().unwrap(), u64::from(snap_meta.gid()));
        assert_eq!(entry.header().mtime().unwrap(), want);
        // No `db.sqlite3` in the source here: the mode falls back to 0644.
        assert_eq!(entry.header().mode().unwrap(), 0o644);
        // The payload is intact under the preserved header.
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"snapshot payload");
    }

    #[test]
    fn db_entry_mode_comes_from_the_source_database() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path();
        let snap = work.join("snap.db");
        fs::write(&snap, b"snapshot payload").unwrap();

        let src = work.join("src");
        fs::create_dir(&src).unwrap();
        // A vaultwarden-typical 0600 database: the entry must carry that
        // mode, not the hardcoded 0644 it used to.
        let db = src.join("db.sqlite3");
        fs::write(&db, b"rawdb").unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();

        let final_path = create(work, "vault.tgz", &snap, &src).unwrap();
        let bytes = fs::read(&final_path).unwrap();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_end(&mut decoded)
            .unwrap();
        let mut archive = tar::Archive::new(&decoded[..]);
        let mut entries = archive.entries().unwrap();
        let entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.path().unwrap().to_string_lossy(), "db.sqlite3");
        assert_eq!(entry.header().mode().unwrap(), 0o600);
    }

    #[test]
    fn artifact_is_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path();
        let snap = work.join("snap.db");
        fs::write(&snap, b"snapshot payload").unwrap();
        let src = work.join("src");
        fs::create_dir(&src).unwrap();

        let final_path = create(work, "vault.tgz", &snap, &src).unwrap();
        // The archive can hold plaintext secrets: it must be 0600 whatever
        // the process umask is (`File::create` alone would leave it at
        // 0666 & ~umask, i.e. 0644 under the usual umask 022).
        let mode = fs::metadata(&final_path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
    }
}
