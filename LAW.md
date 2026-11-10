# LAW — `podmesh-macos-mount` (v2.5.x)

## Non-Negotiable Invariants

1. **Userland-First & Kextless SIP Compliance (`install-userland` / `daemon`)**:
   - By default, the MeshFS volume (`~/MeshFS`) MUST be mounted in **Pure Userland** via **FUSE-T** or **macOS Native NFS Loopback** (`rclone nfsmount` over `/sbin/mount_nfs`, `~/Library/LaunchAgents/pro.xavdp.podmesh-mount.plist`) without requiring `root` elevation, kernel extensions (`.kext`), or weakening macOS System Integrity Protection (SIP).
2. **Explicit Global System Mode (`install-global` / `--global`)**:
   - When headless SSH / AI-agent sessions and GUI Finder sessions across UIDs on `macos-workstation` must access `/Volumes/MeshFS` concurrently (including at boot before GUI login), `podmesh-macos-mount` provides an explicit **Global System Mode** (`/Library/LaunchDaemons/pro.xavdp.podmesh-mount.plist` with `-o allow_other` and `-o volname=MeshFS-CAS`).
3. **Zero Secret Exposure in Process Arguments (`ps aux` / `sysctl kern.procargs2`)**:
   - S3 credentials (`MESHFS_ACCESS_KEY`, `MESHFS_SECRET_KEY`) MUST NEVER be passed on the `rclone` command line. They MUST be injected exclusively via `RCLONE_S3_ACCESS_KEY_ID` and `RCLONE_S3_SECRET_ACCESS_KEY` environment variables.
4. **Graceful VFS Cache Drain Before Unmount (`unmount`)**:
   - Unmounting (`unmount`) MUST write the stop sentinel (`/tmp/podmesh-unmount-<slug>.stop`), poll the local VFS Remote Control endpoint (`127.0.0.1:5572/vfs/stats`) up to 30 seconds until `uploadsInProgress == 0` and `uploadsQueued == 0`, trigger `127.0.0.1:5572/core/quit`, and then invoke `diskutil unmount` / `umount`.
5. **Zero External Dependencies & `#![forbid(unsafe_code)]`**:
   - `Cargo.toml` MUST remain free of third-party crates (`std` only) and `src/main.rs` MUST enforce `#![forbid(unsafe_code)]`.
