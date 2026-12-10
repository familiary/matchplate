# matchplate -- the distributable container.
#
# Turns a Rust sample into a symbolised reference set on Linux: no Windows VM,
# no IDA, no Microsoft-licensed material. The msvc targets link with rust-lld
# against mingw-w64 import libraries (ZPL-2.1) and matchplate's own CRT
# stand-ins.
#
# Build with docker/build.sh, NOT `docker build .`: the build context must be
# `git archive HEAD`, so only tracked, disclosure-scanned files can enter the
# image. A working tree holds reference builds and results (build/, logs/,
# out/) that don't belong in an image.
FROM python:3.12-slim-bookworm

ARG MATCHPLATE_REVISION=unknown
LABEL org.opencontainers.image.title="matchplate" \
      org.opencontainers.image.description="Rust library identification: build reference sets at a sample's exact toolchain and profile, match with MCRIT" \
      org.opencontainers.image.revision="${MATCHPLATE_REVISION}"

# Toolchain. clang + llvm-ar build the msvc support tree
# and compile C for *-w64-mingw32; the mingw gcc packages carry the
# import libraries. libstdc++6 is load-bearing: without it pycxxfilt fails to
# load and C++ demangling degrades SILENTLY. The pipeline no longer uses
# llvm-pdbutil (it reads PDBs with purepdb); Debian's `llvm`
# package still installs it alongside the llvm-ar we need, so it is present --
# as symbols_pe's fallback, not as a dependency.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential clang lld llvm binutils p7zip-full file \
        gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 \
        pkg-config libssl-dev cmake nasm git curl ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY docker/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

# rustup only. run_sample.sh installs each sample's exact rustc on demand, so
# toolchains belong in a volume, not in the image.
RUN useradd --create-home --uid 1000 matchplate
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo \
    PATH=/opt/cargo/bin:/opt/matchplate/.venv/bin:$PATH \
    CARGO_INCREMENTAL=0 \
    MCRIT_SERVER=http://127.0.0.1:8010
RUN mkdir -p /opt/rustup /opt/cargo && chown matchplate: /opt/rustup /opt/cargo
# numeric ids, so the host can resolve them: 1000 is the matchplate user created above
USER 1000
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh \
    && sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain none --no-modify-path \
    && rm /tmp/rustup-init.sh \
    && mkdir -p /opt/cargo/registry /opt/cargo/git
# ^ cargo's download caches, pre-created so a named volume over them comes up
#   user-owned (Docker initialises an empty volume from the image directory).
#   Without them every container re-downloads every crate.

# The repository, from `git archive` (see build.sh).
USER 0
COPY --chown=matchplate:matchplate . /opt/matchplate
# Scripts hardcode .venv/bin/python; point it at the image's interpreter.
RUN mkdir -p /opt/matchplate/.venv/bin \
    && ln -s /usr/local/bin/python /opt/matchplate/.venv/bin/python \
    && ln -s /usr/local/bin/pip /opt/matchplate/.venv/bin/pip \
    && chown -R matchplate: /opt/matchplate/.venv
USER 1000
WORKDIR /opt/matchplate

# The msvc support tree, seeded outside build/ because build/ is a volume at
# runtime and would hide anything baked in there. The entrypoint copies it in.
#
# The runtime volume mountpoints must EXIST in the image, owned by the
# unprivileged user: Docker initialises an empty named volume from the image's
# directory, ownership included. Absent, the volume comes up root-owned and
# nothing can be written -- the first smoke test of this image failed on it.
RUN ./builder/bootstrap_msvc.sh /opt/matchplate/.msvc-seed \
    && mkdir -p /opt/matchplate/build /opt/matchplate/logs /opt/matchplate/out

ENTRYPOINT ["/opt/matchplate/docker/entrypoint.sh"]
CMD ["./run_sample.sh"]
