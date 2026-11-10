# INTENT — `podmesh-macos-mount` (v2.5.x)

## Why `podmesh-macos-mount` Exists

`podmesh-macos-mount` is the **Native Apple macOS FUSE Drive Mount Utility** for the PodMesh and MeshFS v2.5.x ecosystem, engineered specifically for the **`macos-workstation`** node class (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`).

While Linux nodes mount MeshFS directly via kernel FUSE (`fuse3`) and Windows nodes mount `Z:\` via **WinFsp** (`podmesh-windows-mount`), Apple macOS workstations and build nodes require a SIP-compliant, Finder-native filesystem projection of the deduplicated 4 MiB Content-Addressable Storage (CAS) pool.

`podmesh-macos-mount` bridges macOS Sonoma, Sequoia, and Tahoe (`26.x`) directly to the MeshFS S3 WORM Gateway (`podmesh-meshfs-s3`) using **FUSE-T** (kextless NFSv4 loopback), **macOS Native NFS Loopback** (`rclone nfsmount` over `/sbin/mount_nfs`, requiring zero `.pkg` and zero `sudo`), or **macFUSE**:

1. **Kextless Userland-First Volume Projection (`~/MeshFS` & `/Volumes/MeshFS`)**:
   Mounts any MeshFS bucket as a first-class macOS volume (`MeshFS-CAS`) accessible in macOS Finder, Terminal, Xcode, and native Darwin applications without requiring kernel extensions (`.kext`), `sudo` elevation, or disabling System Integrity Protection (SIP).
2. **4 MiB BLAKE3 CAS Deduplication & WORM Compliance**:
   Every file written to the mounted volume is automatically chunked into 4 MiB BLAKE3 blocks by the MeshFS Gateway, deduplicated across Proxmox VE, TrueNAS, Synology, Linux, Windows, and macOS nodes, and protected by fail-closed WORM retention locks while suppressing macOS `._*` AppleDouble metadata pollution (`--noappledouble`, `--noapplexattr`) and normalizing NFD/NFC Unicode filenames.
3. **Dual Posture (`LaunchAgent` Userland vs. `LaunchDaemon` Global System Mode)**:
   Provides both a unprivileged per-user `LaunchAgent` (`~/Library/LaunchAgents/pro.xavdp.podmesh-mount.plist`) and a system-wide `LaunchDaemon` (`/Library/LaunchDaemons/pro.xavdp.podmesh-mount.plist` with `-o allow_other`) so GUI Finder sessions and headless SSH/AI-agent sessions on `macos-workstation` can operate concurrently.
4. **Zero-Dependency, Memory-Safe Rust Binary (`#![forbid(unsafe_code)]`)**:
   Built exclusively with the Rust standard library (`std`) with zero external crate dependencies, compiling in under one second on Apple Silicon and Intel Macs.
