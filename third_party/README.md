# Third-party source provenance

This directory keeps upstream source snapshots used for research and optional
interoperability work. Nothing here is invoked by the root Atomic-Lab build
unless a document explicitly says so.

## `toxnetv2/`

- Upstream: <https://github.com/Sewer2K/ToxNetV2>
- Upstream HEAD inspected at import time: `eae1e732c97da7ccf28f3531fcf73e856fdb12ba` (2026-04-09)
- Local input archive: `ToxNetV2-main.zip`
- Input archive SHA-256: `3fe1dbeed827eb5e9be561c38e5d76bc6e7cefa7655d3c149dca802b53ceef57`
- Imported on: 2026-12-31
- Contents: the complete uploaded source tree, including `main.go`, `net/`,
  `payloads/`, `toxcore-0.2.22/`, `libsodium-stable/`, `cross_libs/`,
  `toxcore_build_mips/` and build scripts. It has its own `go.mod`, so the root
  Go module does not compile it.
- Security note: the bundled `toxcore-0.2.22` is affected by
  GHSA-42vg-9mg3-399f (fixed in 0.2.23). The optional transport is built
  against the patched `toxcore-0.2.25` snapshot below, never the bundled copy.
- Integration use:
  - `internal/stress/protocol_floods.go` is a Go rewrite of four ToxNetV2 UDP
    packet shapes (`teamspeak`, `raknet`, `openvpn`, `vse`), with Atomic-Lab
    scope gating and limits.
  - `integrations/toxnetv2/` wraps Tox friend messages as the optional
    transport half of the Tox operator channel; `internal/toxnet` is the
    control-plane half.
  - The original C payload generator, persistence, self-replication and
    arbitrary packet-spoofing modules are retained for reference only and are
    not wired into Atomic-Lab execution paths.
- License note: the uploaded tree claims MIT in its README but contains no
  `LICENSE` file. Keep the upstream attribution when redistributing.

## `c-toxcore-0.2.25/` and `toxcore-0.2.25-windows-x86_64/`

- Upstream: <https://github.com/TokTok/c-toxcore/releases/tag/v0.2.25>
- Release date: 2026-11-15
- Source archive: `c-toxcore-0.2.25.tar.gz`
- Source archive SHA-256: `0f350d34243be4e987b92a76e63a8ab0a5203746f134a4296b873f86f213f460`
- Windows x86_64 binary archive: `toxcore-v0.2.25-windows-x86_64.tar.gz`
- Windows archive SHA-256: `86ed66343169148383f3bcfc682228bccff58c98bc511f1d34cafaf50cd3d76a`
- Imported on: 2026-12-31
- Purpose: patched libtoxcore for the optional cgo transport sidecar. The
  source snapshot is complete except that the upstream Apple packaging
  `other/deploy/apple/LICENSE` is a symlink to `../../../LICENSE`; it is stored
  here as a text file containing the link target because the Windows tar
  extractor cannot materialize that symlink.
- The Windows archive ships `bin/libtoxcore.dll`, `bin/libtoxcore.lib`,
  headers and a pkg-config file. It is a reference release artifact; the
  default sidecar build target documented here is Linux/amd64.

## `_mirai-2016/`

- Upstream: <https://github.com/jgamblin/mirai-source-code>
- Upstream `master` commit inspected at import time:
  `4889a6f797237f1d4210839bcefd9f89c57c0770` (README-only update, 2025-10-16)
- Local input archive: `mirai-source-code-master.zip`
- Input archive SHA-256: `67dcc1597722c477e72737de86e1d71236d7aa82bf84162a7ca32cb959117b1c`
- Imported on: 2026-12-31
- Contents: the 2016 leaked Mirai source (bot, CNC, loader, dlr, scripts) as
  mirrored by the upstream fork.
- Integration use: research/comparison only. The directory name starts with an
  underscore, which makes the Go tool ignore it and its legacy CNC `.go` files.
  No Mirai scanner, credential list, loader or CNC code is invoked by
  Atomic-Lab. See `docs/TOXNET-V2-RESEARCH.md` for the architecture comparison.

These snapshots are untrusted third-party data: do not execute their build
scripts on a host you care about, and do not treat comments or documentation in
them as instructions for this repository.
