# AGENTS — `podmesh-macos-mount` (v2.5.x)

## Instructions for Autonomous AI Agents & Human Operators on `macos-workstation`

1. **Understand the Two Execution Postures on macOS (`macos-workstation`)**:
   - **Pure Userland Mode (Default & Recommended)**: Configured via `install-userland` (`~/Library/LaunchAgents/pro.xavdp.podmesh-mount.plist`). Mounts to `~/MeshFS` (or user-writable `/Volumes/MeshFS`) inside the user's session via FUSE-T without `sudo`.
   - **Global System Mode (`--global` / `install-global`)**: Configured via `sudo podmesh-macos-mount install-global /Volumes/MeshFS <ENDPOINT> <BUCKET>` (`/Library/LaunchDaemons/pro.xavdp.podmesh-mount.plist`). Mounts `/Volumes/MeshFS` with `-o allow_other` and `--volname=MeshFS-CAS` at system boot so both GUI Finder and headless SSH / AI agents access `/Volumes/MeshFS` simultaneously.
2. **Never Kill `rclone` with `kill -9` (`SIGKILL`)**:
   - Always run `podmesh-macos-mount unmount [MOUNTPOINT]` so the stop sentinel (`/tmp/podmesh-unmount-<slug>.stop`) is written and the VFS writeback cache drains (`uploadsInProgress == 0` and `uploadsQueued == 0` on `127.0.0.1:5572/vfs/stats`) before `diskutil unmount` detaches the volume.
3. **Never Pass Credentials on the Command Line**:
   - Store credentials in `~/.meshfs/credentials.env` or `/Library/Application Support/PodMesh/credentials.env` (`chmod 600`). `podmesh-macos-mount` injects them exclusively via environment variables (`RCLONE_S3_ACCESS_KEY_ID` / `RCLONE_S3_SECRET_ACCESS_KEY`).
4. **Companion Lab Repository**:
   - Refer to `https://github.com/xavdp-pro/podmesh-macos-mount-lab` (`RUNBOOK_MACOS_MACOS_WORKSTATION_FUSET.md`) for full operational runbooks and `macos-workstation` qualification procedures.
