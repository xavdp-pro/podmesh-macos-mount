# AI-First Installation & Configuration Guide (`podmesh-macos-mount` v2.5.x)

This runbook is designed for **autonomous AI Agents** and **Human System Administrators** deploying and operating the native macOS FUSE volume (`~/MeshFS` or `/Volumes/MeshFS`) on **`macos-workstation`** (Apple Silicon `aarch64-apple-darwin` & Intel `x86_64-apple-darwin`) backed by **PodMesh MeshFS 4 MiB CAS**.

---

## 1. Prerequisites on `macos-workstation` (Zero-Sudo `rclone nfsmount` or Optional FUSE-T)

`podmesh-macos-mount` preserves 100% macOS System Integrity Protection (SIP) with zero `.kext` kernel extensions. In Pure Userland mode, only `rclone` via Homebrew is required (`podmesh-macos-mount` automatically selects `rclone nfsmount` over macOS's built-in `/sbin/mount_nfs` loopback when FUSE-T or `cmount` is absent):

```bash
# Zero-sudo userland prerequisite on Apple Silicon (/opt/homebrew) or Intel (/usr/local)
brew install rclone

# Optional: Install FUSE-T + upstream cmount-enabled rclone if FUSE-T backend is desired
# brew tap macos-fuse-t/homebrew-cask && brew install --cask fuse-t
```

Binary discovery order on `macos-workstation`:
1. `/Library/Application Support/PodMesh/bin/rclone`
2. `/opt/homebrew/bin/rclone` (Apple Silicon Homebrew)
3. `/usr/local/bin/rclone` (Intel Homebrew)
4. `rclone` on system `PATH`

---

## 2. Core Doctrine: Pure Userland by Default vs. Global System Mode Under the Hood

### Posture A: Pure Userland Mode (DEFAULT & RECOMMENDED)
- **Why we recommend Pure Userland**: Following the Shaper OS userland-first security principle, a filesystem mount runs under the unprivileged user account (`~/MeshFS`), managed by a user `LaunchAgent` (`~/Library/LaunchAgents/pro.xavdp.podmesh-mount.plist`) with zero `sudo` elevation.
- **How to configure**:
  ```bash
  podmesh-macos-mount install-userland ~/MeshFS http://127.0.0.1:9000 meshfs-default
  ```
- **How to verify**:
  ```bash
  podmesh-macos-mount status http://127.0.0.1:9000
  ls -la ~/MeshFS
  ```

---

### Posture B: Global System Mode (`--global` / `install-global`)
- **When to use**: When `macos-workstation` operates as a headless build/AI-agent node over SSH or when multiple user accounts and Finder GUI sessions must access `/Volumes/MeshFS` simultaneously from boot.
- **How it works under the hood**:
  - Registers `/Library/LaunchDaemons/pro.xavdp.podmesh-mount.plist`.
  - Runs `podmesh-macos-mount supervise /Volumes/MeshFS <ENDPOINT> <BUCKET> --global`.
  - Passes `-o allow_other` and `-o volname=MeshFS-CAS` to the FUSE mount so all local sessions (GUI Finder + SSH + background AI agents) have concurrent access to `/Volumes/MeshFS`.
- **How to activate Global System Mode**:
  ```bash
  podmesh-macos-mount unmount ~/MeshFS
  sudo podmesh-macos-mount install-global /Volumes/MeshFS http://127.0.0.1:9000 meshfs-default
  ```
- **How to switch back to Pure Userland Mode**:
  ```bash
  sudo podmesh-macos-mount unmount /Volumes/MeshFS
  sudo podmesh-macos-mount uninstall
  podmesh-macos-mount install-userland ~/MeshFS http://127.0.0.1:9000 meshfs-default
  ```

---

## 3. Credentials Configuration (`0600` Fail-Closed Policy & macOS Keychain)

Create `~/.config/podmesh/macos-mount.env` (or `~/.meshfs/credentials.env`) with strict `0600` or `0400` permissions (files with group/world bits such as `0644` are rejected with a `SECURITY VIOLATION`), or store the secret key in macOS Keychain (`security add-generic-password -s podmesh-macos-mount -a <ACCESS_KEY> -w <SECRET_KEY>`):

```ini
MESHFS_ACCESS_KEY=<YOUR_ACCESS_KEY>
MESHFS_SECRET_KEY=<YOUR_SECRET_KEY>
```

Secure the file permissions:
```bash
chmod 600 ~/.config/podmesh/macos-mount.env
```

---

## 4. Graceful Unmount & Zero Data Loss Guarantee

Never run `kill -9` on `rclone` while writes are in flight. Always use:

```bash
podmesh-macos-mount unmount ~/MeshFS
# or in Global Mode:
sudo podmesh-macos-mount unmount /Volumes/MeshFS
```

This command:
1. Writes the stop sentinel `/tmp/podmesh-unmount-<slug>.stop` so the `supervise` watchdog loop exits cleanly.
2. Polls `http://127.0.0.1:5572/vfs/stats` up to 30 seconds until `uploadsInProgress == 0` and `uploadsQueued == 0`.
3. Sends `POST http://127.0.0.1:5572/core/quit` and invokes `diskutil unmount` / `umount`.
