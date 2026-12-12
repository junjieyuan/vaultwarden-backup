//! Optional OpenPGP encryption of the finished archive, via the system
//! `gpg`; the plaintext archive is removed once encryption succeeded.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

/// Validate the recipients before any backup work: formats are checked
/// locally; the keyring check needs one `gpg --list-keys`. Only full
/// 40-hex-digit fingerprints are accepted (short keyids are subject to
/// collision attacks), matched case-insensitively against every fingerprint
/// in the keyring — primary keys and subkeys alike, since `gpg --encrypt`
/// accepts both as recipients.
///
/// Beyond membership, a recipient must name a *usable* key: expired,
/// revoked or otherwise invalid keys, and keys without an encryption
/// capability, all make `gpg --encrypt` fail — after the whole backup is
/// done, and a failed `encrypt()` destroys the finished archive. Catching
/// those here costs one `--list-keys` and saves the entire run.
pub fn check_recipients(recipients: &[String]) -> Result<()> {
    for r in recipients {
        validate_recipient(r)?;
    }
    if recipients.is_empty() {
        return Ok(());
    }
    let out = Command::new("gpg")
        .arg("--list-keys")
        .arg("--with-colons")
        .output()
        .with_context(|| "run `gpg` (is GnuPG installed and in PATH?)")?;
    if !out.status.success() {
        bail!(
            "gpg --list-keys failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let keys = parse_keyring(&String::from_utf8_lossy(&out.stdout));
    for r in recipients {
        check_recipient(&keys, r)?;
    }
    Ok(())
}

/// Encrypt `plain` to `<plain>.gpg` (written as `<plain>.gpg.part` first,
/// then renamed); the plaintext is removed afterwards.
pub fn encrypt(plain: &Path, recipients: &[String]) -> Result<PathBuf> {
    let dir = plain
        .parent()
        .with_context(|| "archive has no parent directory")?;
    let name = plain
        .file_name()
        .with_context(|| "archive has no file name")?
        .to_string_lossy()
        .to_string();
    let final_path = dir.join(format!("{name}.gpg"));
    let part = dir.join(format!("{name}.gpg.part"));

    let mut cmd = Command::new("gpg");
    // The input is already a gzip-compressed `.tgz`: gpg's default zlib
    // compression would only burn CPU re-compressing incompressible data,
    // so disable it (`--compress-algo none` is transparent on decrypt).
    cmd.args([
        "--batch",
        "--no-tty",
        "--quiet",
        "--compress-algo",
        "none",
        "--encrypt",
    ]);
    for r in recipients {
        cmd.arg("--recipient").arg(r);
    }
    cmd.arg("--output").arg(&part).arg(plain);

    let status = cmd.status().with_context(|| "run `gpg --encrypt`")?;
    if !status.success() {
        let _ = fs::remove_file(&part);
        // Never leave a plaintext next to a failed encryption: the caller
        // keeps no copy, so the archive is gone either way.
        let _ = fs::remove_file(plain);
        bail!("gpg --encrypt exited with {status}");
    }

    // gpg creates its output world-readable (observed: 0644 under umask
    // 022); tighten it before the rename so the ciphertext is owner-only
    // like the plaintext archive it replaces.
    fs::set_permissions(&part, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("set permissions on {}", part.display()))?;
    fs::rename(&part, &final_path)
        .with_context(|| format!("rename {} -> {}", part.display(), final_path.display()))?;
    // Plaintext never lingers next to the ciphertext.
    fs::remove_file(plain).with_context(|| format!("remove plaintext {}", plain.display()))?;

    Ok(final_path)
}

/// Accept only the 40-hex-digit fingerprint (primary keys and subkeys
/// alike — the check is format-only; which key `gpg --encrypt` uses is its
/// own concern).
fn validate_recipient(spec: &str) -> Result<()> {
    let hex_ok = spec.bytes().all(|b| b.is_ascii_hexdigit());
    if spec.len() != 40 || !hex_ok {
        bail!(
            "recipient '{spec}' must be a full 40-hex-digit fingerprint \
             (short keyids are rejected for collision safety); get one with \
             `gpg --list-keys --fingerprint`"
        );
    }
    Ok(())
}

/// One `pub`/`sub` record of `gpg --list-keys --with-colons`, reduced to
/// what the recipient check needs: the fingerprint, the validity character
/// (field 2) and the capability string (field 12).
#[derive(Debug)]
struct KeyPart {
    /// Lowercased 40-hex fingerprint, from the `fpr` line that follows the
    /// record.
    fpr: String,
    /// Validity character: the trust states (`o`, `q`, `n`, `m`, `f`, `u`)
    /// all mean a usable key; the states `unusable_state` knows (`e`, `r`,
    /// `i`, `d`, `b`) mean `gpg --encrypt` would refuse the key.
    valid: char,
    /// The capability string contains `e`: this part can encrypt itself (a
    /// subkey, or an RSA primary key with the encrypt usage). Observed as
    /// a lower-case letter; the upper-case letters on primary keys only
    /// mirror capabilities available through subkeys, which the subkey
    /// scan below covers directly.
    encrypts: bool,
}

/// A parsed public key: the primary record plus its subkey records.
#[derive(Debug)]
struct Key {
    primary: KeyPart,
    subs: Vec<KeyPart>,
}

/// The unusable validity state behind a validity character, if any. Every
/// state listed here makes `gpg --encrypt` skip the key (observed: it
/// reports the key as unusable and fails the run); unknown characters are
/// treated as usable rather than refusing keys gpg would accept.
fn unusable_state(valid: char) -> Option<&'static str> {
    match valid {
        'e' => Some("expired"),
        'r' => Some("revoked"),
        'i' => Some("invalid"),
        'd' => Some("disabled"),
        'b' => Some("bad"),
        _ => None,
    }
}

/// Parse `gpg --list-keys --with-colons` output into keys with their
/// subkeys. Only the `pub`/`sub`/`fpr` lines matter; `tru`/`uid`/`sig`/
/// `rev` lines are ignored. Each `fpr` line follows the record it belongs
/// to; a record whose fingerprint never arrives is malformed and dropped.
fn parse_keyring(list_output: &str) -> Vec<Key> {
    let mut keys: Vec<Key> = Vec::new();
    // The pub/sub record whose `fpr` line has not arrived yet.
    let mut pending: Option<(bool, KeyPart)> = None;
    for line in list_output.lines() {
        let mut fields = line.split(':');
        match fields.next() {
            // A new primary record supersedes any pending one.
            Some("pub") => pending = Some((false, key_part(&mut fields))),
            Some("sub") => pending = Some((true, key_part(&mut fields))),
            Some("fpr") => {
                let Some((is_sub, mut part)) = pending.take() else {
                    continue;
                };
                // fpr line, 0-based field 9: the 40-hex-digit fingerprint.
                part.fpr = fields.nth(8).unwrap_or_default().to_lowercase();
                if part.fpr.is_empty() {
                    continue;
                }
                if is_sub {
                    if let Some(key) = keys.last_mut() {
                        key.subs.push(part);
                    }
                } else {
                    keys.push(Key {
                        primary: part,
                        subs: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
    keys
}

/// Build a `KeyPart` from a `pub`/`sub` record whose field 0 has already
/// been consumed: field 1 is the validity character, field 11 the
/// capability string.
fn key_part(fields: &mut std::str::Split<'_, char>) -> KeyPart {
    KeyPart {
        fpr: String::new(),
        valid: fields.next().and_then(|s| s.chars().next()).unwrap_or('-'),
        encrypts: fields.nth(9).unwrap_or_default().contains('e'),
    }
}

/// Check one recipient against the parsed keyring.
///
/// The fingerprint must match a primary or subkey fingerprint. The primary
/// key's state governs the whole key — gpg refuses every part of an
/// expired/revoked key even when a subkey is still valid — and the named
/// part's own state matters when the recipient names a subkey (stricter
/// than gpg may be, deliberately: an expired subkey fingerprint is a
/// broken recipient either way, and failing here beats failing after the
/// backup). Finally, the key must have an encryption capability: gpg
/// resolves any recipient fingerprint to the key's encryption material, so
/// even a signing-subkey recipient works as long as the key has a usable
/// encryption subkey or an encrypting primary.
fn check_recipient(keys: &[Key], recipient: &str) -> Result<()> {
    let r = recipient.to_lowercase();
    let found = keys.iter().find_map(|key| {
        if key.primary.fpr == r {
            Some((key, &key.primary, false))
        } else {
            key.subs
                .iter()
                .find_map(|sub| (sub.fpr == r).then_some((key, sub, true)))
        }
    });
    let Some((key, part, is_sub)) = found else {
        bail!(
            "no public key {recipient} in the local gpg keyring; verify the \
             fingerprint with `gpg --list-keys --fingerprint` and \
             import the key first (gpg --import)"
        );
    };
    if let Some(state) = unusable_state(key.primary.valid) {
        bail!(
            "recipient {recipient}: the primary key is {state}; renew or \
             replace the key, or choose a different recipient"
        );
    }
    if is_sub && let Some(state) = unusable_state(part.valid) {
        bail!(
            "recipient {recipient}: the named subkey is {state}; choose the \
             primary key's fingerprint or a different recipient"
        );
    }
    let can_encrypt = key.primary.encrypts
        || key
            .subs
            .iter()
            .any(|s| s.encrypts && unusable_state(s.valid).is_none());
    if !can_encrypt {
        bail!(
            "recipient {recipient}: the key has no usable encryption subkey; \
             add one with `gpg --quick-add-key {}`, or choose a different \
             recipient",
            key.primary.fpr.to_uppercase()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real `gpg --list-keys --with-colons` excerpts (gpg 2.4), trimmed to
    // the lines the parser reads.

    /// ed25519 key: certify+sign primary, encryption subkey.
    const KEYRING_ED25519: &str = "\
tru:o:1:1797060452:1:3:1:5
pub:u:255:22:47E2F2C9CBA88959:1797060452:::u:::scESC:::::ed25519:::0:
fpr:::::::::84E6B4CEDDA059218798FD5F47E2F2C9CBA88959:
uid:u::::1797060452::F2E7::Test User <test@example.com>::::::::::0:
sub:u:255:18:7AEE470D0F6FD16E:1797060452::::::e:::::cv25519::
fpr:::::::::D340F5F915CF9F7C9D88B3E07AEE470D0F6FD16E:
";

    /// The same key, expired since 2020 (faked-time generation).
    const KEYRING_EXPIRED: &str = "\
pub:e:255:22:9382868A7010F002:1577836800:1577923200::u:::sc:::::ed25519:::0:
fpr:::::::::4348D6A65897B9BC9FDB31D69382868A7010F002:
sub:e:255:18:6B80961841F0F0F8:1577836800:1577923200:::::e:::::cv25519::
fpr:::::::::2365A675A11636712A889DDB6B80961841F0F0F8:
";

    /// Sign-only ed25519 key: no encryption subkey at all.
    const KEYRING_SIGN_ONLY: &str = "\
pub:u:255:22:CBDEB39E286C2455:1797060559:::u:::scSC:::::ed25519:::0:
fpr:::::::::76FB7953AC6BE44A3FAAB884CBDEB39E286C2455:
";

    /// Key with an encryption subkey and a signing subkey.
    const KEYRING_TWO_SUBS: &str = "\
pub:u:255:22:0441BC6EF0CDA89D:1797062093:::u:::scESC:::::ed25519:::0:
fpr:::::::::893D0D7AAD64D79BDAA6FC8A0441BC6EF0CDA89D:
sub:u:255:18:67CFE60CAAAF0B78:1797062093::::::e:::::cv25519::
fpr:::::::::0A1F55CF3AD44A468253C90D67CFE60CAAAF0B78:
sub:u:255:22:3B2C2B6DFBE61E9C:1797062093::::::s:::::ed25519::
fpr:::::::::34588B661FB5D3E2D05E19673B2C2B6DFBE61E9C:
";

    /// RSA batch-generated key: the primary itself encrypts (capability
    /// string `escarESCA` — note the `r` in there is a capability letter,
    /// while the validity is the `u` in field 2).
    const KEYRING_RSA_BATCH: &str = "\
pub:u:2048:1:C5BA56E30774F7D5:1797062629:::u:::escarESCA::::::23::0:
fpr:::::::::98A1B39697B720321E4830B9C5BA56E30774F7D5:
";

    #[test]
    fn recipient_format_is_checked() {
        let fpr = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        assert!(validate_recipient(fpr).is_ok());
        // Short keyids are rejected outright: only full 40-hex fingerprints.
        assert!(
            validate_recipient(&fpr[..16]).is_err(),
            "16-hex keyid rejected"
        );
        assert!(
            validate_recipient(&fpr[..8]).is_err(),
            "8-hex keyid rejected"
        );
        assert!(validate_recipient("0123456789").is_err());
        // 40 chars but not hex.
        assert!(validate_recipient(&"g".repeat(40)).is_err());
        assert!(validate_recipient("").is_err());
    }

    #[test]
    fn parse_keyring_extracts_parts() {
        let keys = parse_keyring(KEYRING_ED25519);
        assert_eq!(keys.len(), 1);
        let key = &keys[0];
        assert_eq!(key.primary.fpr, "84e6b4cedda059218798fd5f47e2f2c9cba88959");
        assert_eq!(key.primary.valid, 'u');
        // The ed25519 primary cannot encrypt itself (capability `scESC`).
        assert!(!key.primary.encrypts);
        assert_eq!(key.subs.len(), 1);
        assert_eq!(key.subs[0].fpr, "d340f5f915cf9f7c9d88b3e07aee470d0f6fd16e");
        assert_eq!(key.subs[0].valid, 'u');
        assert!(key.subs[0].encrypts);
        // The RSA batch key's primary encrypts itself.
        let keys = parse_keyring(KEYRING_RSA_BATCH);
        assert!(keys[0].primary.encrypts);
        assert!(keys[0].subs.is_empty());
    }

    #[test]
    fn usable_keys_pass() {
        let keys = parse_keyring(KEYRING_ED25519);
        // Primary and subkey fingerprints both pass; matching is
        // case-insensitive.
        check_recipient(&keys, "84E6B4CEDDA059218798FD5F47E2F2C9CBA88959").unwrap();
        check_recipient(&keys, "D340F5F915CF9F7C9D88B3E07AEE470D0F6FD16E").unwrap();
        let keys = parse_keyring(KEYRING_RSA_BATCH);
        check_recipient(&keys, "98A1B39697B720321E4830B9C5BA56E30774F7D5").unwrap();
    }

    #[test]
    fn unknown_fingerprint_is_rejected() {
        let keys = parse_keyring(KEYRING_ED25519);
        let err = check_recipient(&keys, &"f".repeat(40)).unwrap_err();
        assert!(err.to_string().contains("no public key"), "{err:?}");
    }

    #[test]
    fn expired_key_is_rejected() {
        let keys = parse_keyring(KEYRING_EXPIRED);
        // Both the primary and the subkey fingerprint are refused, naming
        // the state.
        let err = check_recipient(&keys, "4348D6A65897B9BC9FDB31D69382868A7010F002").unwrap_err();
        assert!(err.to_string().contains("expired"), "{err:?}");
        let err = check_recipient(&keys, "2365A675A11636712A889DDB6B80961841F0F0F8").unwrap_err();
        assert!(err.to_string().contains("expired"), "{err:?}");
    }

    #[test]
    fn expired_primary_rejects_even_a_valid_subkey() {
        // An expired primary key poisons the whole key; a valid-looking
        // subkey under it is refused too (conservative: gpg's behavior for
        // this mix is undocumented, and an expired primary is a broken key
        // state either way).
        let list = "\
pub:e:255:22:AAAAAAAAAAAAAAAA:1577836800:1577923200::u:::scESC:::::ed25519:::0:
fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:
sub:u:255:18:BBBBBBBBBBBBBBBB:1577836800:::u:::::e:::::cv25519::
fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:
";
        let keys = parse_keyring(list);
        let err = check_recipient(&keys, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap_err();
        assert!(err.to_string().contains("primary"), "{err:?}");
    }

    #[test]
    fn key_without_encryption_is_rejected() {
        let keys = parse_keyring(KEYRING_SIGN_ONLY);
        let err = check_recipient(&keys, "76FB7953AC6BE44A3FAAB884CBDEB39E286C2455").unwrap_err();
        assert!(err.to_string().contains("encryption subkey"), "{err:?}");
    }

    #[test]
    fn signing_subkey_recipient_works_when_key_can_encrypt() {
        // gpg resolves the recipient to the key's encryption material: a
        // signing-subkey fingerprint is accepted as long as the key has a
        // usable encryption subkey (observed: `gpg --encrypt` succeeds).
        let keys = parse_keyring(KEYRING_TWO_SUBS);
        check_recipient(&keys, "34588B661FB5D3E2D05E19673B2C2B6DFBE61E9C").unwrap();
    }
}
