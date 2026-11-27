# PodMesh macOS Mount (`podmesh-macos-mount` v2.5.x)

Native Apple macOS Drive Mount Utility (`~/MeshFS` & `/Volumes/MeshFS`) for the **PodMesh MeshFS 4 MiB Content-Addressable Storage (CAS)** engine, tailored for **`macos-workstation`** (Apple Silicon `aarch64-apple-darwin` & Intel `x86_64-apple-darwin` on macOS Sonoma, Sequoia, and Tahoe `26.x`).

---

## Architectural Philosophy: Pure Userland by Default, Global System Mode Under the Hood

In accordance with **Shaper OS / PodMesh Sovereignty Laws**, `podmesh-macos-mount` enforces a **Userland-First** security posture powered by a three-tier kextless-first backend resolver (**FUSE-T** -> **macFUSE** -> **macOS Native NFS Loopback** via `rclone nfsmount` & `/sbin/mount_nfs` — zero `.kext`, zero `.pkg` required, zero `sudo`, 100% System Integrity Protection / SIP compliant), while providing an explicit, documented **Global System Mode (`--global` / `install-global`)** when concurrent cross-session visibility (macOS Finder GUI + headless SSH / AI-agent sessions on `macos-workstation`) is required.

| Mode | Command | Target Mountpoint | `launchd` Unit | Privileges Required | Visible in Finder GUI | Visible in Headless SSH / Other Users | Recommended Use Case |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Pure Userland (DEFAULT & RECOMMENDED)** | `daemon` / `install-userland` | `~/MeshFS` (or user-writable `/Volumes/MeshFS`) | `~/Library/LaunchAgents/pro.xavdp.podmesh-mount.plist` | **None** (Standard user token, zero `sudo`, zero `.kext`) | Yes (`MeshFS-CAS`) | Same-UID SSH sessions | **Default macOS workstation (`macos-workstation`) usage.** Zero privilege escalation, 100% SIP-compliant via FUSE-T or built-in macOS Native NFS Loopback (`rclone nfsmount`). |
| **2. Global System Mode (Under the Hood)** | `daemon --global` / `install-global` | `/Volumes/MeshFS` (`-o allow_other`, `-o volname=MeshFS-CAS`) | `/Library/LaunchDaemons/pro.xavdp.podmesh-mount.plist` | **`root` / `sudo`** | Yes (Full Read/Write) | Yes (All SSH sessions, services, and AI agents) | **Multi-user / AI-Agent SSH automation & CI/CD** on `macos-workstation` where boot-time mounting prior to GUI login and cross-UID access are required. |

---

## Key Features in v2.5.x

1. **Three-Tier Kextless-First Mount Engine (100% SIP-Compliant on Apple Silicon)**:
   - Modern Apple Silicon Macs (`M1`–`M5`) require booting into Recovery Mode (`csrutil` / Reduced Security) to load legacy third-party `.kext` kernel extensions.
   - `podmesh-macos-mount` automatically resolves:
     1. **FUSE-T** (`/Library/Application Support/fuse-t`, `/opt/homebrew/lib/libfuse-t.dylib`) when installed with a `cmount`-enabled `rclone` binary.
     2. **macFUSE** (`/Library/Filesystems/macfuse.fs`) as secondary FUSE fallback.
     3. **macOS Native NFS Loopback** (`rclone nfsmount` over `/sbin/mount_nfs`), enabling true zero-`sudo`, zero-`.pkg` userland operation out of the box with standard Homebrew `brew install rclone`.
2. **Zero External Crate Dependencies (`#![forbid(unsafe_code)]`)**:
   - Written purely against the Rust standard library (`std`) with `#![forbid(unsafe_code)]`. Compiles in `< 2s` on both `aarch64-apple-darwin` and `x86_64-apple-darwin` linking solely against `/usr/lib/libSystem.B.dylib`.
3. **Fail-Closed Credential Hygiene (`ps aux` & `sysctl kern.procargs2` Safe)**:
   - Refuses to start with missing or world/group-readable (`mode & 0o077 != 0`) credential files (`FAIL-CLOSED` / `SECURITY VIOLATION`).
   - Resolves `MESHFS_ACCESS_KEY` and `MESHFS_SECRET_KEY` from environment variables, `0600`/`0400` env files (`~/.config/podmesh/macos-mount.env`, `~/.meshfs/credentials.env`, `/etc/podmesh/macos-mount.env`), or macOS Keychain (`/usr/bin/security find-generic-password -s podmesh-macos-mount`), injecting them exclusively via environment variables (`RCLONE_S3_ACCESS_KEY_ID`, `RCLONE_S3_SECRET_ACCESS_KEY`, and an independent 128-bit CSPRNG `RCLONE_RC_PASS` persisted atomically in `~/.config/podmesh/rc-macos.token` with `0600` mode and `MetadataExt::uid() == geteuid()` verification).
4. **macOS AppleDouble Suppression & Unicode NFD/NFC Normalization**:
   - Passes `--noappledouble`, `--noapplexattr`, `--local-unicode-normalization`, and `--no-unicode-normalization=false` so macOS Finder never pollutes the immutable 4 MiB BLAKE3 CAS buckets with `._*` AppleDouble files while preserving seamless NFD/NFC accented filenames.
5. **Graceful VFS Writeback Cache Drain (`unmount`) & Stranded Cache Receipt**:
   - Polls authenticated `http://127.0.0.1:5572/vfs/stats` in-process over `std::net::TcpStream` (zero `curl` subprocesses, zero argv token exposure) up to 30 seconds until `"uploadsInProgress": 0` and `"uploadsQueued": 0` (emitting `/tmp/podmesh-macos-stranded-cache.json` without destructive cache wipe on timeout), detaches via `/sbin/umount` / `diskutil unmount` with `/sbin/mount` disappearance verification, and signals `/core/quit`.

---

## Quick Start on `macos-workstation` (CLI Reference)

```bash
# 1. Install rclone via Homebrew (zero sudo needed; optional FUSE-T cask also supported)
brew install rclone

# 2. Configure 0600 credentials (never group/world-readable)
mkdir -p ~/.config/podmesh
cat << 'EOF' > ~/.config/podmesh/macos-mount.env
MESHFS_ACCESS_KEY=<YOUR_ACCESS_KEY>
MESHFS_SECRET_KEY=<YOUR_SECRET_KEY>
EOF
chmod 600 ~/.config/podmesh/macos-mount.env

# 3. Default & Recommended: Configure persistent Pure Userland auto-mount at login
podmesh-macos-mount install-userland ~/MeshFS http://127.0.0.1:9000 meshfs-default

# 4. Optional (Under the Hood): Configure Global System Mode (/Volumes/MeshFS with -o allow_other)
sudo podmesh-macos-mount install-global /Volumes/MeshFS http://127.0.0.1:9000 meshfs-default

# 5. Graceful Unmount (Drains VFS writeback cache before detaching volume)
podmesh-macos-mount unmount ~/MeshFS

# 6. Check Mount Backend, Gateway Health & Authenticated VFS RC Statistics
podmesh-macos-mount status http://127.0.0.1:9000
```

---

## Companion Laboratory Repository

All live qualification reports on `macos-workstation`, FUSE-T throughput benchmarks, and SHAPER Council counter-reviews are maintained in:
- `https://github.com/xavdp-pro/podmesh-macos-mount-lab` (branch `v2.5.x`)

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
