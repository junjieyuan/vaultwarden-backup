# Development

Build, test, release-reproducibility and lint setup for vaultwarden-backup.
See [README.md](README.md) for using the tool.

## Build & test

Requires Rust **1.100 or newer** (enforced via `rust-version` in
`Cargo.toml`). A [`rust-toolchain.toml`](rust-toolchain.toml) pins the
toolchain (with `clippy`/`rustfmt` components) for rustup users — clone and
`cargo build` just works, in CI too.

```sh
cargo build --release   # -> target/release/vwb
cargo test              # unit + integration (incl. real-binary CLI tests)
```

`cargo test` needs `gpg` on `PATH` (the integration tests generate throwaway
keys in a temporary `GNUPGHOME`).

`rusqlite` uses the `bundled` feature (compiles SQLite; no system libsqlite
needed).

## Reproducible builds

Release artifacts are built so the same source tree produces the same bytes —
no machine-specific path or timestamp is embedded:

- `--remap-path-prefix` rewrites the checkout and the cargo home to fixed
  prefixes (`/vwb`, `/cargo`), so panic locations and other compiler-emitted
  paths no longer carry the build directory or the registry path;
- `-ffile-prefix-map` in `CFLAGS` does the same for the bundled C code
  (SQLite, aws-lc), which the `cc` crate picks up from the environment;
- `TAR_OPTIONS` normalizes the release `.tar.gz` too — entry mtimes pinned to
  the tagged commit's time, root-owned entries, no gzip timestamp — so the
  archive itself is reproducible, not just the binary inside;
- the build environment is pinned: the exact rustc patch in
  `rust-toolchain.toml` (the Dockerfile's rust image matches it),
  `ubuntu-26.04` runners, and the `cross` version in the release workflow —
  the musl/aarch64 targets build through cross-rs containers (image tag =
  cross version), which mount the host's toolchain in as their rustc, so
  pinning cross pins their C toolchains too.

The flags are set in [`.github/workflows/release.yml`](.github/workflows/release.yml),
and the `reproducible` CI job builds the host and musl binaries twice from two
different checkout paths and requires byte-identical output — a leak
introduced by a dependency or build script fails CI instead of reaching a
release. The job covers the native builds; the cross targets rely on the
pinned containers above.

To rebuild and compare against a release:

```sh
RUSTFLAGS="--remap-path-prefix=$PWD=/vwb --remap-path-prefix=$HOME/.cargo=/cargo" \
CFLAGS="-ffile-prefix-map=$PWD=/vwb" \
  cargo build --release --locked
```

For the musl target, install `musl-tools` (cc-rs needs its `musl-gcc`
wrapper) and add `--target x86_64-unknown-linux-musl`.

Compare the extracted `vwb` binary, or the `.tar.gz` itself. Exact
byte-identity also requires the same build-environment generation: the
runner image behind the native x86_64-gnu build receives updates over time,
so cross-machine identity is best-effort for that target. The remap flags
apply to native builds only; the cross-built targets embed the containers'
fixed paths instead.

The Docker image gets the same treatment: it builds inside the digest-pinned
`rust` image with the remap flags, and BuildKit pins the image `created`
timestamp to the tagged commit via `SOURCE_DATE_EPOCH`. Its `apt` layer still
drifts as package versions move — pinning that would mean a snapshot repo,
which is not worth the maintenance.

## Format & lint (pre-commit)

Formatting, linting and commit-message format are enforced by local
[pre-commit](https://pre-commit.com) hooks (`.pre-commit-config.yaml`):

- `conventional-pre-commit` — validates the Conventional Commits format of
  every commit message (commit-msg stage)
- `rust-fmt` — `cargo fmt`: auto-fixes on commit, so a commit can
  never land unformatted
- `rust-clippy` — `cargo clippy --all-targets --all-features`: fails the
  commit on any warning

The lint policy itself lives in `Cargo.toml` (`[lints]`: rust `warnings` and
the whole `clippy::all` default set are `deny`, and `unwrap`/`expect` are
banned outside tests via `clippy::unwrap_used`/`expect_used`), so
`cargo build`, `cargo clippy` and the hooks all share the same
warnings-are-errors policy — the command line stays free of `-- -D warnings`
flag duplication.

The same fmt/clippy/test checks run in CI on every push and PR
(`.github/workflows/ci.yml`).

Install once per clone: `uvx pre-commit install`. If `uv` cache pruning
removes the hook's environment, commits fail closed until you re-run that
command. Manual check: `uvx pre-commit run --all-files`.
