# LINEAGE — `podmesh-macos-mount`

- **2026-11-04 (`v2.5.0-dev` Canonical Parity & `macos-workstation` Architecture)**:
  Brought to 100% production feature parity with `podmesh-windows-mount` as a zero-dependency (`std`-only, `#![forbid(unsafe_code)]`) Rust driver for Apple macOS (`aarch64-apple-darwin` & `x86_64-apple-darwin`).
- **2026-11-04 (`v2.5.1` Council Hardening & `macos-workstation` Apple M5 Qualification)**:
  Implemented macOS Keychain secret lookup (`/usr/bin/security find-generic-password -s podmesh-macos-mount`) and `0400` env-file loading (`/etc/podmesh/macos-mount.env`, `~/.config/podmesh/macos-mount.env`) with zero plaintext secrets in LaunchAgent/LaunchDaemon plists, authenticated RC loopback (`--rc-user=podmesh` + `RCLONE_RC_PASS`), bounded VFS cache (`--vfs-cache-max-size=10G`), `--local-unicode-normalization`, and stranded cache receipt generation (`/tmp/podmesh-macos-stranded-cache.json`).
- **2026-11-04 (`v2.5.2` Gate 3 Surgical Closure)**:
  Removed all hardcoded fallback credentials (strict fail-closed credential resolution), enforced `<= 0600` (`mode & 0o077 == 0`) permission checks on env files, replaced S3 secret slicing with an independent 128-bit CSPRNG hex token from `/dev/urandom` for `RCLONE_RC_PASS`, and verified 12/12 unit tests.
- **2026-11-05 (`v2.5.2` Apple M5 Live Qualification & Zero-Sudo `NativeNfsLoopback` Backend)**:
  Added `FuseBackend::NativeNfsLoopback` (`rclone nfsmount` over `/sbin/mount_nfs`) and automatic Homebrew `rclone` `cmount` capability detection for zero-`sudo`, zero-`.pkg`, 100% SIP-compliant userland mounts on macOS `26.6` (`aarch64-apple-darwin`). Aligned AppleDouble flags (`--noappledouble`, `--noapplexattr`), hardened userland `umount`-first volume detachment, added `PODMESH_KEYCHAIN_PATH` isolation support, and qualified 15/15 unit tests plus live multi-chunk 4 MiB CAS + Unicode NFD/NFC roundtrips on Apple M5 hardware.
