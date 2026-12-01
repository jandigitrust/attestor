FROM rust:1.98.0-bookworm@sha256:82150a52ec202c1b14d7817e14516c392bb7f5cfebd88f1ed531cb37ebd39922 AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang libclang-dev libssl-dev libtss2-dev pkg-config perl python3 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /source
COPY server/Cargo.toml server/Cargo.lock server/
COPY server/src/ server/src/
COPY scripts/collect_licenses.py scripts/
COPY third_party/ third_party/
COPY LICENSE THIRD_PARTY_NOTICES.md ./
RUN cargo build --locked --release --manifest-path server/Cargo.toml && \
    cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu \
      --manifest-path server/Cargo.toml > /tmp/attestor-metadata.json && \
    python3 scripts/collect_licenses.py /tmp/attestor-metadata.json \
      /source/attestor-server-third-party-licenses.tar.gz

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3 libtss2-esys-3.0.2-0 libtss2-tcti-device0 libtss2-tctildr0 && \
    rm -rf /var/lib/apt/lists/*
COPY --from=build /source/server/target/release/attestor-server /usr/local/bin/attestor-server
COPY --from=build /source/attestor-server-third-party-licenses.tar.gz /usr/share/licenses/attestor-server/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/attestor-server/
RUN ldd /usr/local/bin/attestor-server > /tmp/runtime-libs && \
    ! grep -q 'not found' /tmp/runtime-libs && rm /tmp/runtime-libs

ENTRYPOINT ["/usr/local/bin/attestor-server"]
