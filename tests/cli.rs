//! Real-binary CLI tests: every invocation goes through the built executable
//! (`CARGO_BIN_EXE_*`), covering the `backup` subcommand's long-option-only
//! surface, the type/value cross-checks, environment-variable handling, and
//! the OpenPGP path with throwaway keys in a temporary GNUPGHOME.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{bin, fingerprint_of, list_dir, list_fprs, make_sample_source, unpack};

/// A ready `backup` subcommand for a real-binary run with the full long-flag
/// set: `--source-type local` / `--local-source` / `--target-type local` /
/// `--local-target` / `--name` / `--database-type sqlite` /
/// `--encryption-type <encryption_type>` / one `--recipient` per entry.
fn backup_cmd(
    src: &Path,
    target: &Path,
    name: &str,
    encryption_type: &str,
    recipients: &[&str],
) -> std::process::Command {
    let mut cmd = common::backup_cmd();
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(target);
    cmd.arg("--name").arg(name);
    cmd.arg("--database-type").arg("sqlite");
    cmd.arg("--encryption-type").arg(encryption_type);
    cmd.arg("--retention-period").arg("unlimited");
    for r in recipients {
        cmd.arg("--recipient").arg(*r);
    }
    cmd
}

/// The clap-level required options of the `backup` subcommand: the
/// type/enum selectors and `--name`. (`--local-source`, `--local-target`,
/// `--recipient` are not clap-required; they are cross-checked against the
/// declared types in preflight.)
fn assert_usage_err(err: &anyhow::Error) {
    let s = err.to_string();
    for word in [
        "--source-type",
        "--target-type",
        "--name",
        "--database-type",
        "--encryption-type",
        "--retention-period",
    ] {
        assert!(s.contains(word), "usage missing {word}:\n{s}");
    }
}

#[test]
fn cli_no_args_fails_naming_subcommand() {
    // No subcommand: nothing can run, and the error must name `backup`.
    let out = std::process::Command::new(bin()).output().unwrap();
    assert!(!out.status.success(), "no-args run must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("backup"),
        "the error must name the required subcommand: {stderr}"
    );
}

#[test]
fn cli_backup_no_args_fails_listing_required() {
    let out = common::backup_cmd().output().unwrap();
    assert!(!out.status.success(), "no-args run must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_usage_err(&anyhow::anyhow!("{stderr}"));
    assert!(
        stderr.contains("required"),
        "should be a usage error, got: {stderr}"
    );
}

#[test]
fn cli_all_env_vars_succeed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    let mut cmd = common::backup_cmd();
    cmd.env_clear();
    cmd.env("PATH", std::env::var("PATH").unwrap());
    cmd.env("VWB_SOURCE_TYPE", "local");
    cmd.env("VWB_LOCAL_SOURCE", &src);
    cmd.env("VWB_TARGET_TYPE", "local");
    cmd.env("VWB_LOCAL_TARGET", &target);
    cmd.env("VWB_NAME", "env-run");
    cmd.env("VWB_DATABASE_TYPE", "sqlite");
    cmd.env("VWB_ENCRYPTION_TYPE", "none");
    cmd.env("VWB_RETENTION_PERIOD", "unlimited");
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "one stdout line per target: {stdout:?}");
    let path: PathBuf = lines[0].into();
    assert!(path.exists());
    let fname = path.file_name().unwrap().to_string_lossy().to_string();
    assert!(fname.starts_with("env-run-"), "{fname}");
}

#[test]
fn cli_cli_option_overrides_env() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");
    let other = root.join("other-out");

    let mut cmd = common::backup_cmd();
    cmd.env_clear();
    cmd.env("PATH", std::env::var("PATH").unwrap());
    cmd.env("VWB_SOURCE_TYPE", "local");
    cmd.env("VWB_LOCAL_SOURCE", &src);
    cmd.env("VWB_TARGET_TYPE", "local");
    cmd.env("VWB_LOCAL_TARGET", &other);
    cmd.env("VWB_NAME", "x");
    cmd.env("VWB_DATABASE_TYPE", "sqlite");
    cmd.env("VWB_ENCRYPTION_TYPE", "none");
    cmd.env("VWB_RETENTION_PERIOD", "unlimited");
    cmd.arg("--local-target").arg(&target); // CLI wins
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    assert_eq!(
        path.parent().unwrap(),
        &target,
        "CLI --local-target must override env"
    );
}

#[test]
fn cli_multiple_local_targets_comma_and_repeat() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let a = root.join("a");
    let b = root.join("b");
    let c = root.join("c");

    // `a,b` in one comma-separated value, plus a second occurrence:
    // three targets must be delivered, one stdout line each.
    let mut cmd = common::backup_cmd();
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target")
        .arg(format!("{},{}", a.display(), b.display()));
    cmd.arg("--local-target").arg(&c);
    cmd.arg("--name").arg("multi");
    cmd.arg("--database-type").arg("sqlite");
    cmd.arg("--encryption-type").arg("none");
    cmd.arg("--retention-period").arg("unlimited");
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "one stdout line per target: {stdout:?}");
    for line in &lines {
        let p = Path::new(line);
        assert!(p.exists(), "missing {}", p.display());
        assert!(
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("multi-")
        );
    }
    for t in [&a, &b, &c] {
        assert_eq!(
            list_dir(t).len(),
            1,
            "exactly one archive in {}",
            t.display()
        );
    }
}

#[test]
fn cli_local_source_flag_missing_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let target = root.join("out");

    // --source-type local declared, but --local-source is absent: the
    // type/value cross-check must fail before any work.
    let mut cmd = common::backup_cmd();
    cmd.arg("--source-type").arg("local");
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(&target);
    cmd.arg("--name").arg("n");
    cmd.arg("--database-type").arg("sqlite");
    cmd.arg("--encryption-type").arg("none");
    cmd.arg("--retention-period").arg("unlimited");
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "missing --local-source must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("--local-source"),
        "error must name the missing flag: {stderr}"
    );
    assert!(
        !target.exists(),
        "nothing may be written on preflight failure"
    );
}

#[test]
fn cli_local_target_flag_missing_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // --target-type local declared, but no --local-target.
    let mut cmd = common::backup_cmd();
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--name").arg("n");
    cmd.arg("--database-type").arg("sqlite");
    cmd.arg("--encryption-type").arg("none");
    cmd.arg("--retention-period").arg("unlimited");
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "missing --local-target must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("--local-target"),
        "error must name the missing flag: {stderr}"
    );
    assert!(
        !target.exists(),
        "nothing may be written on preflight failure"
    );
}

#[test]
fn gpg_recipient_produces_gpg_and_no_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // A fresh key in a throwaway homedir. %no-protection keeps the key
    // unpassphrased so no pinentry is ever needed.
    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    fs::write(
        g1.join("keyfile"),
        "Key-Type: RSA\nKey-Length: 2048\nName-Real: wtest\n%no-protection\n%commit\n",
    )
    .unwrap();
    let out = std::process::Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--gen-key",
            g1.join("keyfile").to_str().unwrap(),
        ])
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fpr = fingerprint_of(g1.clone()).unwrap();

    let mut cmd = backup_cmd(&src, &target, "enc", "openpgp", &[&fpr]);
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    assert!(path.exists(), "reported {} missing", path.display());
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".tgz.gpg"),
        "expected .tgz.gpg, got {}",
        path.display()
    );
    // gpg's own output is world-readable (0644 under umask 022); the
    // delivered ciphertext must be tightened to owner-only.
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    // The plaintext archive must not linger, and no .part leftovers.
    let leftovers: Vec<String> = list_dir(&target)
        .into_iter()
        .filter(|n| n.ends_with(".tgz") || n.contains(".part"))
        .collect();
    assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");

    // Decrypt back to the original archive and prove it unpacks.
    let plain = root.join("decrypted");
    let dec = std::process::Command::new("gpg")
        .args(["--batch", "--quiet", "--decrypt", "--output"])
        .arg(&plain)
        .arg(&path)
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(
        dec.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    let entries = unpack(&plain);
    assert!(entries.contains_key("db.sqlite3"));
    assert!(entries.contains_key("config.json"));
}

/// Generate a key in `gnupg_home` with `gpg --quick-gen-key` and return its
/// primary fingerprint. `extra_args` are passed to gpg before the command
/// (e.g. `--faked-system-time` to mint an already-expired key).
fn quick_gen_key(
    gnupg_home: &Path,
    uid: &str,
    usage: &str,
    expire: &str,
    extra_args: &[&str],
) -> String {
    let mut args = vec!["--batch", "--pinentry-mode", "loopback", "--passphrase", ""];
    args.extend_from_slice(extra_args);
    args.extend_from_slice(&["--quick-gen-key", uid, "default", usage, expire]);
    let out = std::process::Command::new("gpg")
        .args(&args)
        .env("GNUPGHOME", gnupg_home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fingerprint_of(gnupg_home.to_path_buf()).unwrap()
}

#[test]
fn gpg_expired_recipient_fails_before_any_backup_work() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // A key generated at faked time 2020-01-01 with a 1-day expiry: truly
    // expired in real time, so `gpg --list-keys` reports validity `e` and
    // `gpg --encrypt` would refuse it — after a full backup run. The
    // preflight must catch it before any work.
    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    let fpr = quick_gen_key(
        &g1,
        "Expired <expired@example.com>",
        "default",
        "1d",
        &["--faked-system-time", "20200101T000000"],
    );

    let mut cmd = backup_cmd(&src, &target, "enc-exp", "openpgp", &[&fpr]);
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(
        !out.status.success(),
        "an expired recipient must fail the run"
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("expired"),
        "stderr must name the state: {stderr}"
    );
    // The recipient check runs before the targets are even prepared.
    assert!(
        !target.exists(),
        "no backup work may happen for an unusable recipient"
    );
}

#[test]
fn gpg_recipient_without_encryption_fails_before_any_backup_work() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // A sign-only key: no encryption subkey at all, so `gpg --encrypt`
    // would fail with "unusable public key" — after a full backup run.
    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    let fpr = quick_gen_key(&g1, "Sign Only <sign@example.com>", "sign", "never", &[]);

    let mut cmd = backup_cmd(&src, &target, "enc-signonly", "openpgp", &[&fpr]);
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(
        !out.status.success(),
        "a key without encryption must fail the run"
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("encryption subkey"),
        "stderr must explain why: {stderr}"
    );
    assert!(
        !target.exists(),
        "no backup work may happen for an unusable recipient"
    );
}

#[test]
fn gpg_uppercase_fingerprint_works() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    fs::write(
        g1.join("keyfile"),
        "Key-Type: RSA\nKey-Length: 2048\nName-Real: upcase\n%no-protection\n%commit\n",
    )
    .unwrap();
    let out = std::process::Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--gen-key",
            g1.join("keyfile").to_str().unwrap(),
        ])
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fpr = fingerprint_of(g1.clone()).unwrap();
    let uppercase = fpr.to_uppercase();

    // gpg keyids are hexadecimal and matched case-insensitively; an
    // upper-case fingerprint must pass preflight and encrypt.
    let mut cmd = backup_cmd(&src, &target, "enc-up", "openpgp", &[&uppercase]);
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".tgz.gpg"),
        "{}",
        path.display()
    );

    // And it decrypts back to the original archive.
    let plain = root.join("decrypted-up");
    let dec = std::process::Command::new("gpg")
        .args(["--batch", "--quiet", "--decrypt", "--output"])
        .arg(&plain)
        .arg(&path)
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(
        dec.status.success(),
        "decrypt: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    let entries = unpack(&plain);
    assert!(entries.contains_key("db.sqlite3"));
    assert!(entries.contains_key("config.json"));
}

#[test]
fn gpg_comma_separated_recipients_work() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // Two recipients in one throwaway homedir.
    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    for name in ["k1", "k2"] {
        let keyfile = g1.join(format!("{name}.keyfile"));
        fs::write(
            &keyfile,
            format!(
                "Key-Type: RSA\nKey-Length: 2048\nName-Real: {name}\n%no-protection\n%commit\n"
            ),
        )
        .unwrap();
        let out = std::process::Command::new("gpg")
            .args([
                "--batch",
                "--no-tty",
                "--gen-key",
                keyfile.to_str().unwrap(),
            ])
            .env("GNUPGHOME", &g1)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "keygen {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let fprs = list_fprs(&g1);
    assert_eq!(fprs.len(), 2, "expected two keys in keyring");

    // One comma-separated --recipient value: the CLI must split it, and the
    // ciphertext must carry one pubkey-encr packet per recipient.
    let joined = format!("{},{}", fprs[0], fprs[1]);
    let mut cmd = backup_cmd(&src, &target, "enc2", "openpgp", &[&joined]);
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".tgz.gpg")
    );

    let packets = std::process::Command::new("gpg")
        .args(["--batch", "--no-tty", "--list-packets"])
        .arg(&path)
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(
        packets.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&packets.stderr)
    );
    let count = String::from_utf8_lossy(&packets.stdout)
        .lines()
        .filter(|l| l.contains("pubkey enc packet"))
        .count();
    assert_eq!(count, 2, "one public-key encr packet per recipient");

    // Repeated-flag form: same effect, parsed as two separate recipients.
    let mut cmd = backup_cmd(&src, &target, "enc3", "openpgp", &[&fprs[0], &fprs[1]]);
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".tgz.gpg")
    );
}

#[test]
fn gpg_recipients_via_env_var_comma_separated() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // Two recipients in one throwaway homedir; they are supplied only
    // through the VWB_RECIPIENTS env var (comma-separated), not the CLI.
    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    for name in ["k1", "k2"] {
        let keyfile = g1.join(format!("{name}.keyfile"));
        fs::write(
            &keyfile,
            format!(
                "Key-Type: RSA\nKey-Length: 2048\nName-Real: {name}\n%no-protection\n%commit\n"
            ),
        )
        .unwrap();
        let out = std::process::Command::new("gpg")
            .args([
                "--batch",
                "--no-tty",
                "--gen-key",
                keyfile.to_str().unwrap(),
            ])
            .env("GNUPGHOME", &g1)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "keygen {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let fprs = list_fprs(&g1);
    assert_eq!(fprs.len(), 2, "expected two keys in keyring");

    // No --recipient flag. Recipients arrive only via VWB_RECIPIENTS,
    // comma-separated. If clap did not split the env value on the
    // delimiter, the joined string would be an invalid recipient and
    // preflight would fail.
    let mut cmd = common::backup_cmd();
    cmd.env("GNUPGHOME", &g1);
    cmd.env("VWB_RECIPIENTS", format!("{},{}", fprs[0], fprs[1]));
    cmd.env("VWB_ENCRYPTION_TYPE", "openpgp");
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(&target);
    cmd.arg("--name").arg("enc-env");
    cmd.env("VWB_RETENTION_PERIOD", "unlimited");
    cmd.arg("--database-type").arg("sqlite");
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".tgz.gpg")
    );

    let packets = std::process::Command::new("gpg")
        .args(["--batch", "--no-tty", "--list-packets"])
        .arg(&path)
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(packets.status.success());
    let count = String::from_utf8_lossy(&packets.stdout)
        .lines()
        .filter(|l| l.contains("pubkey enc packet"))
        .count();
    assert_eq!(count, 2, "both env var recipients must reach gpg");

    // Single-recipient env value (no comma) must still work: the common
    // cron case of exporting one fingerprint.
    let mut cmd = common::backup_cmd();
    cmd.env("GNUPGHOME", &g1);
    cmd.env("VWB_RECIPIENTS", &fprs[0]);
    cmd.env("VWB_ENCRYPTION_TYPE", "openpgp");
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(&target);
    cmd.arg("--name").arg("enc-env1");
    cmd.env("VWB_RETENTION_PERIOD", "unlimited");
    cmd.arg("--database-type").arg("sqlite");
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    let packets = std::process::Command::new("gpg")
        .args(["--batch", "--no-tty", "--list-packets"])
        .arg(&path)
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(packets.status.success());
    let count = String::from_utf8_lossy(&packets.stdout)
        .lines()
        .filter(|l| l.contains("pubkey enc packet"))
        .count();
    assert_eq!(count, 1, "single env var recipient");

    // Command line wins over the env var: --recipient with one key must
    // produce exactly that key's packet, not the env value's two.
    let mut cmd = common::backup_cmd();
    cmd.env("GNUPGHOME", &g1);
    cmd.env("VWB_RECIPIENTS", format!("{},{}", fprs[0], fprs[1]));
    cmd.env("VWB_ENCRYPTION_TYPE", "openpgp");
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(&target);
    cmd.arg("--name").arg("enc-override");
    cmd.env("VWB_RETENTION_PERIOD", "unlimited");
    cmd.arg("--database-type").arg("sqlite");
    cmd.arg("--recipient").arg(&fprs[0]);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let path: PathBuf = stdout.lines().next().unwrap().into();
    let packets = std::process::Command::new("gpg")
        .args(["--batch", "--no-tty", "--list-packets"])
        .arg(&path)
        .env("GNUPGHOME", &g1)
        .output()
        .unwrap();
    assert!(packets.status.success());
    let count = String::from_utf8_lossy(&packets.stdout)
        .lines()
        .filter(|l| l.contains("pubkey enc packet"))
        .count();
    assert_eq!(count, 1, "CLI --recipient must override VWB_RECIPIENTS");
}

#[test]
fn gpg_bad_recipient_fails_before_anything() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // Empty throwaway homedir: the unknown fingerprint is then absent
    // from a working (empty) keyring, so the preflight fails with the
    // keyring-specific error — without ever opening a real keyring.
    let g1 = root.join("g1");
    fs::create_dir_all(&g1).unwrap();
    let mut cmd = backup_cmd(
        &src,
        &target,
        "n",
        "openpgp",
        &["0000000000000000000000000000000000000000"],
    );
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "unknown recipient must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("gpg keyring"),
        "error must point at the keyring: {stderr}"
    );
    assert!(
        !target.exists(),
        "nothing may be written on preflight failure"
    );
}

#[test]
fn gpg_failing_list_keys_fails_before_anything() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // A GNUPGHOME gpg itself cannot use: the homedir is a file, so
    // gpg's keyring access fails and --list-keys exits non-zero.
    // The preflight must report that gpg failure, not a missing key.
    let g1 = root.join("g1");
    fs::write(&g1, b"not a directory").unwrap();
    let mut cmd = backup_cmd(
        &src,
        &target,
        "n",
        "openpgp",
        &["0000000000000000000000000000000000000000"],
    );
    cmd.env("GNUPGHOME", &g1);
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "broken homedir must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("--list-keys failed"),
        "error must report the gpg failure: {stderr}"
    );
    assert!(
        !stderr.contains("gpg keyring"),
        "a gpg failure is not a missing key: {stderr}"
    );
    assert!(
        !target.exists(),
        "nothing may be written on preflight failure"
    );
}

#[test]
fn gpg_missing_binary_fails_at_preflight() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");
    // PATH holds only a fresh empty directory: gpg is not found, and the
    // preflight (before target creation) must report it.
    let empty_path = root.join("empty-bin");
    fs::create_dir_all(&empty_path).unwrap();

    let mut cmd = backup_cmd(
        &src,
        &target,
        "n",
        "openpgp",
        &["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"],
    );
    cmd.env("PATH", &empty_path);
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "missing gpg must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("gpg"), "error must mention gpg: {stderr}");
    assert!(
        !target.exists(),
        "nothing may be written on preflight failure"
    );
}

#[test]
fn cli_unsupported_database_type_fails_at_parse() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    let mut cmd = common::backup_cmd();
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(&target);
    cmd.arg("--name").arg("n");
    cmd.arg("--database-type").arg("mysql");
    cmd.arg("--encryption-type").arg("none");
    cmd.arg("--retention-period").arg("unlimited");
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "invalid db type must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("sqlite"),
        "usage must list the possible values: {stderr}"
    );
    assert!(
        !target.exists(),
        "parse failure must not touch the target directory"
    );
}

#[test]
fn encryption_type_openpgp_requires_recipient() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // No --recipient at all: the mode/recipients cross-check must fail
    // before any work; no gpg is involved at this stage.
    let mut cmd = backup_cmd(&src, &target, "n", "openpgp", &[]);
    let out = cmd.output().unwrap();
    assert!(
        !out.status.success(),
        "openpgp without --recipient must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("--recipient"),
        "error must point at the missing recipient: {stderr}"
    );
    assert!(!target.exists(), "nothing may be written");
}

#[test]
fn encryption_type_none_forbids_recipient() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    // --recipient with --encryption-type none: a plaintext run must not
    // silently take recipients; the check fires before keyring access, so
    // no gpg is needed.
    let mut cmd = backup_cmd(
        &src,
        &target,
        "n",
        "none",
        &["0000000000000000000000000000000000000000"],
    );
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "none with --recipient must fail");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("plaintext"),
        "error must name the plaintext/recipient conflict: {stderr}"
    );
    assert!(!target.exists(), "nothing may be written");
}

#[test]
fn cli_unsupported_encryption_type_fails_at_parse() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    let mut cmd = common::backup_cmd();
    cmd.arg("--source-type").arg("local");
    cmd.arg("--local-source").arg(&src);
    cmd.arg("--target-type").arg("local");
    cmd.arg("--local-target").arg(&target);
    cmd.arg("--name").arg("n");
    cmd.arg("--database-type").arg("sqlite");
    cmd.arg("--encryption-type").arg("rot13");
    cmd.arg("--retention-period").arg("unlimited");
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "invalid enc type must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        stderr.contains("openpgp"),
        "usage must list the possible values: {stderr}"
    );
    assert!(
        !target.exists(),
        "parse failure must not touch the target directory"
    );
}

#[test]
fn cli_long_forms_work() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");
    let mut cmd = backup_cmd(&src, &target, "n", "none", &[]);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// A full, otherwise-valid run with a bad `--retention-period` value: clap
// rejects it at parse time (naming the flag) before any work, so nothing is
// written.
#[test]
fn cli_retention_invalid_value_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    let target = root.join("out");

    for bad in ["0d", "0h", "d", "h", "1x", "+1d", "abc", ""] {
        let mut cmd = common::backup_cmd();
        cmd.arg("--source-type").arg("local");
        cmd.arg("--local-source").arg(&src);
        cmd.arg("--target-type").arg("local");
        cmd.arg("--local-target").arg(&target);
        cmd.arg("--name").arg("n");
        cmd.arg("--database-type").arg("sqlite");
        cmd.arg("--encryption-type").arg("none");
        cmd.arg("--retention-period").arg(bad);
        let out = cmd.output().unwrap();
        assert!(
            !out.status.success(),
            "invalid retention value {bad:?} must fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            stderr.contains("--retention-period"),
            "error must name the flag: {stderr}"
        );
        assert!(!target.exists(), "nothing may be written on parse failure");
    }
}

// Every accepted form (`<N>d`, `<N>h`, `unlimited`) must parse and deliver.
#[test]
fn cli_retention_period_valid_forms() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = make_sample_source(root);
    for form in ["7d", "2h", "unlimited"] {
        let target = root.join(format!("out-{form}"));
        let mut cmd = common::backup_cmd();
        cmd.arg("--source-type").arg("local");
        cmd.arg("--local-source").arg(&src);
        cmd.arg("--target-type").arg("local");
        cmd.arg("--local-target").arg(&target);
        cmd.arg("--name").arg("n");
        cmd.arg("--database-type").arg("sqlite");
        cmd.arg("--encryption-type").arg("none");
        cmd.arg("--retention-period").arg(form);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "valid retention value {form} must succeed; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "one stdout line per target: {stdout:?}");
        let path: PathBuf = lines[0].into();
        assert!(path.exists(), "missing {}", path.display());
    }
}
