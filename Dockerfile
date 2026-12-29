# SOURCE_DATE_EPOCH pins the image `created`/history timestamps (a BuildKit
# special build arg); docker.yml passes the tagged commit's time.
ARG SOURCE_DATE_EPOCH

# Build needs a C compiler (rusqlite bundled SQLite); the default rust image has one.
# The rust patch matches rust-toolchain.toml.
FROM docker.io/library/rust:1.101.0-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be AS build
WORKDIR /build
# Same fixed path prefixes as the release workflow (README "Reproducible builds").
ENV RUSTFLAGS="--remap-path-prefix=/build=/vwb --remap-path-prefix=/usr/local/cargo=/cargo"
ENV CFLAGS="-ffile-prefix-map=/build=/vwb -ffile-prefix-map=/usr/local/cargo=/cargo"
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# Runtime needs gpg (openpgp) and must match the build's glibc — no alpine/musl.
FROM docker.io/library/debian:trixie-slim@sha256:d7e12182ce18b85b93007c1dedf31f2d29e01ccf3182cc4017c709b6259bc132
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gnupg \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/vwb /usr/local/bin/vwb
ENTRYPOINT ["vwb", "backup"]
