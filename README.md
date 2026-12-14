# Hasher -- Now with Linux support!

Fast file hash verifier and digest calculator for Windows and Linux, written in Rust with both a terminal CLI (`hashcheck`), a native desktop GUI (`hasher`), and Windows Explorer context-menu integration.

## Features

- **Fast streaming I/O**: Reads files through a 4 MiB buffer with constant memory usage and shows a progress bar when file size reaches 32 MiB or larger.
- **Supported algorithms**: `SHA-256` (default), `SHA-512`, `SHA-384`, `SHA-1`, `MD5`, `CRC32`, and `BLAKE3`.
- **Auto-detection**: Infers algorithm by normalized digest length or algorithm prefix (`sha256:...`, `sha256-...` SRI, etc.; 64-character hex defaults to `SHA-256`, use `-a blake3` or `blake3:` for `BLAKE3`).
- **Unmistakable verdicts**: Displays `[ OK ]   IDENTICAL` in green on match (`exit 0`) and `[ !! ]   NOT IDENTICAL. BE CAUTIOUS.` in red with mismatched hex characters highlighted on mismatch (`exit 1`).
- **Single-pass multi-hash picker**: Compute one algorithm or all 7 in a single read pass and copy results directly to the Windows clipboard (`hashcheck -g <file>`).
- **Desktop GUI**: Native `eframe`/`egui` window (`hasher.exe`) supporting file dialogs, drag-and-drop, clipboard digest detection, progress bar, and cancellation.
- **Data-driven configuration**: Supported algorithm metadata lives in `HashAlgorithm` (`src/algo.rs`), and Windows installer/uninstaller behavior reads from `scripts/windows-config.json`.
- **Batch Check & Save (`Batch Check` tab)**: Import folders (optionally including subfolders), select files, or drag-and-drop multiple targets, auto-fill expected hashes from `.txt`/checksum manifests or clipboard lines, verify rows concurrently with a `>= 5` files `> 2 GiB` storage saturation warning, and export single-file (`Save Hash`) or folder (`Save Hashes`) manifests with automatic `.txt` fallback prompts when algorithms are mixed or primary writes fail.
- **Multi-GB streaming pipeline**: Uses Windows `FILE_FLAG_SEQUENTIAL_SCAN`, double-buffered I/O (`stream_file_pipelined`), parallel multi-engine chunk hashing, and `blake3/rayon` acceleration across all supported algorithms.

## Install on Windows

Requires a Rust toolchain (`rust-version = "1.85"`) and Windows PowerShell. No administrator privileges are needed; everything installs into your user profile (`%LOCALAPPDATA%\hasher\bin`, User `PATH`, Start Menu `Hasher.lnk`, and `HKCU\Software\Classes\*\shell`).

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install.ps1
```

To remove binaries, Start Menu shortcut, `PATH` entry, and Explorer context menu items:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/uninstall.ps1
```
## Install on Linux-------------------------------------------------------------------------------
# Installing Hasher on Linux

This guide covers building, installing, configuring file-manager context menus, and uninstalling Hasher (`hasher` GUI and `hashcheck` CLI) on Linux.

## 1. Prerequisites

### Required Tools

- **Python 3 (`python3`)**: Required by `scripts/install.sh` and `scripts/uninstall.sh` to parse `scripts/linux-config.json` and manage desktop/file-manager configurations.
- **Rust toolchain (`cargo` / `rustc >= 1.85`)**: Required to compile from source (not needed when passing `--skip-build` with prebuilt binaries in `target/release/`).

### GUI Build Dependencies

When building from source, `eframe` and `rfd` (`xdg-portal`) need Wayland/X11, OpenGL/EGL, and D-Bus development headers.

- **Debian / Ubuntu**:

  ```bash
  sudo apt install build-essential pkg-config libx11-dev libxi-dev libxcursor-dev libxrandr-dev libxkbcommon-dev libwayland-dev libgl-dev libegl-dev libdbus-1-dev libgtk-3-dev
  ```

- **Fedora**:

  ```bash
  sudo dnf install gcc pkgconf-pkg-config libX11-devel libXi-devel libXcursor-devel libXrandr-devel libxkbcommon-devel wayland-devel mesa-libGL-devel mesa-libEGL-devel dbus-devel gtk3-devel
  ```

- **Arch Linux**:

  ```bash
  sudo pacman -S base-devel pkgconf libx11 libxi libxcursor libxrandr libxkbcommon wayland libglvnd dbus gtk3
  ```

### Optional Runtime Integrations

- **Native file dialogs (`xdg-desktop-portal`)**: `hasher` uses XDG Desktop Portals on Linux, which desktop environments such as GNOME (`xdg-desktop-portal-gtk` / `xdg-desktop-portal-gnome`) and KDE Plasma (`xdg-desktop-portal-kde`) provide out of the box.
- **Top-level Nautilus context menus**: Install `python3-nautilus` (Debian/Ubuntu) or `nautilus-python` (Fedora/Arch) to place Hasher directly in the top-level right-click menu in GNOME Files instead of the **Scripts** submenu.

### Preflight Check

Run the installer's built-in preflight check before building:

```bash
./scripts/install.sh --check-deps
```

If you already have release binaries in `target/release/` and want to skip checking for `cargo`:

```bash
./scripts/install.sh --check-deps --skip-build
```

## 2. Installation

Make sure the scripts are executable if your clone does not already preserve `+x`:

```bash
chmod +x scripts/install.sh scripts/uninstall.sh
```

### User-Scope Install (Recommended, No `sudo`)

```bash
./scripts/install.sh
```

This builds `cargo build --release --locked` and installs for the current user:

- Binaries: `~/.local/bin/hasher` and `~/.local/bin/hashcheck`
- Desktop entry: `~/.local/share/applications/hasher.desktop`
- Icon: `~/.local/share/icons/hicolor/scalable/apps/hasher.svg`
- `PATH` setup: If `~/.local/bin` is not in `$PATH`, the installer prompts (or appends automatically in non-interactive shells) a guarded `# >>> hasher PATH >>>` block to `~/.profile`. Reload your shell or log out and back in if `~/.local/bin` was just added.

### System-Wide Install (`sudo`)

```bash
sudo ./scripts/install.sh --system
```

This installs binaries and shared desktop assets system-wide:

- Binaries: `/usr/local/bin/hasher` and `/usr/local/bin/hashcheck`
- Desktop entry: `/usr/share/applications/hasher.desktop`
- Icon: `/usr/share/icons/hicolor/scalable/apps/hasher.svg`
- Context menus: Uses `/usr/share/...` paths for Dolphin, Nemo, and `nautilus-python`, and targets `$SUDO_USER`'s home directory for per-user Nautilus fallback scripts and Thunar `uca.xml`. (If run in a direct root shell without `SUDO_USER`, per-user Nautilus fallback scripts and Thunar `uca.xml` are skipped with a warning.)

### Skip Compilation (`--skip-build`)

If `target/release/hasher` and `target/release/hashcheck` are already built:

```bash
./scripts/install.sh --skip-build
```

## 3. File Manager Context Menus

During installation, `scripts/install.sh` auto-detects installed file managers on `PATH` and registers two GUI actions from `scripts/linux-config.json`:

1. **Verify Hash with Hasher** (`hasher --verify -- %F`)
   - Single file: Probes clipboard for a valid hash and starts verification automatically if found; otherwise opens the Single File tab ready for paste or `.txt` checksum import.
   - Multiple files or folder: Opens the **Batch Check** tab, auto-loads a sibling checksum file if unique, and starts verification.
2. **Get Hash with Hasher** (`hasher --get-hash -- %F`)
   - Single file: Computes `SHA-256` immediately, copies the digest to the clipboard, and auto-saves `checksum.txt` (when **Auto-save checksum.txt** is enabled).
   - Multiple files or folder: Opens the **Batch Check** tab, computes `SHA-256` across all targets, and auto-saves `checksums.txt` in the common folder (when **Auto-save checksums.txt** is enabled).

### Per-File-Manager Details

| File Manager | Installed Location (`--user`) | Installed Location (`--system`) | Notes |
|---|---|---|---|
| **GNOME Files (Nautilus)** | `~/.local/share/nautilus-python/extensions/hasher_menu.py` or `~/.local/share/nautilus/scripts/` | `/usr/share/nautilus-python/extensions/hasher_menu.py` or `$SUDO_USER` scripts | Uses `nautilus-python` when available; otherwise installs fallback scripts under **Scripts**. Restart Nautilus with `nautilus -q` after install. |
| **KDE Dolphin** | `~/.local/share/kio/servicemenus/hasher.desktop` | `/usr/share/kio/servicemenus/hasher.desktop` | Also writes `kservices5/ServiceMenus/hasher.desktop` if a Plasma 5 service menu directory exists. |
| **Cinnamon Nemo** | `~/.local/share/nemo/actions/hasher-verify.nemo_action` and `hasher-get-hash.nemo_action` | `/usr/share/nemo/actions/...` | Works on single files, multiple files, and folders. |
| **XFCE Thunar** | `~/.config/Thunar/uca.xml` | `$SUDO_USER/.config/Thunar/uca.xml` | Safely inserts/updates `hasher-VerifyHashWithHasher` and `hasher-GetHashWithHasher` `<action>` entries after saving a `.bak` backup. |

## 4. CLI and GUI Usage

### Terminal CLI (`hashcheck`)

```bash
# Compute SHA-256 (default) or another supported algorithm
hashcheck file.iso
hashcheck -a blake3 file.iso

# Verify a file against a digest or checksum file (argument order auto-detected)
hashcheck file.iso <expected_hex>
hashcheck file.iso checksum.sha256

# Batch-verify a manifest
hashcheck -c SHA256SUMS.txt

# Interactive algorithm picker with clipboard copy
hashcheck -g file.iso

# Launch the GUI detached from the terminal
hashcheck --gui
```

### Desktop GUI (`hasher`)

```bash
hasher
hasher --verify -- file.iso
hasher --get-hash -- file.iso
hasher --get-hash --algo blake3 -- file.iso
```

In the GUI, **Auto-save `checksum.txt`** (Single File) and **Auto-save `checksums.txt`** (Batch Check) default to enabled and write `<algo>:<hex>` lines when computation or verification succeeds, while preserving **Save Hash** and **Save Hashes** for custom filenames.

## 5. Running Tests on Linux

```bash
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

If `bats` (Bash Automated Testing System) is installed, run the installer test suite:

```bash
bats tests/linux_installer.bats
```

## 6. Uninstalling

For a user-scope install:

```bash
./scripts/uninstall.sh
```

For a system-wide install:

```bash
sudo ./scripts/uninstall.sh --system
```

`uninstall.sh` removes installed binaries, the `.desktop` entry, the SVG icon, the `# >>> hasher PATH >>>` block in `~/.profile` (user scope), and all Hasher context-menu entries while preserving unrelated `~/.profile` lines and existing Thunar custom actions in `uca.xml`.

## 7. Troubleshooting

- **Context menu does not appear in Nautilus**: Run `nautilus -q` to restart Nautilus and reload extensions or scripts.
- **No file dialog opens in minimal window managers**: Ensure an `xdg-desktop-portal` backend (such as `xdg-desktop-portal-gtk` or `xdg-desktop-portal-kde`) and D-Bus session are running.
- **`hasher` / `hashcheck` not found after `--user` install**: Reload your login profile (`source ~/.profile`) or start a new login shell so `~/.local/bin` is on `$PATH`.
- **Wayland clipboard clears after `hashcheck -g` exits**: On Linux, clipboard ownership can drop after a CLI process exits unless a desktop clipboard manager (such as Klipper or CopyQ) is running. Use the GUI (`hasher --get-hash`) to keep the window open while pasting.
-----------------------------------------------
## CLI Usage (`hashcheck`)

### Verify a file against a hash or hash file

Argument order between hash and file is detected automatically:

```powershell
hashcheck <hash> <file>
hashcheck <file> <hash>
hashcheck <file> checksum.sha256
```

### Compute a file hash

Defaults to `SHA-256`, or pass `-a <algo>` (`crc32`, `md5`, `sha1`, `sha256`, `sha384`, `sha512`, `blake3`):

```powershell
hashcheck <file>
hashcheck -a blake3 <file>
```

### Quick hash picker and clipboard copy

Opens an interactive algorithm picker (`Enter` selects `SHA-256`, `1`-`7` selects a single algorithm, `A` computes all 7 in a single streaming pass), copies single bare hex or `ALGO: digest` lines to the clipboard, and pauses before exit:

```powershell
hashcheck -g <file>
```

### Batch verify checksum manifests

Supports GNU (`sha256sum`) and OpenSSL-style checksum manifest files:

```powershell
hashcheck -c SHA256SUMS.txt
```

### Options and Exit Codes

- `-i`, `--interactive <FILE>`: Interactive verification flow (auto-probes clipboard for a copied digest).
- `-g`, `--get-hash <FILE>`: Quick algorithm picker with clipboard copy and pause.
- `-f`, `--hash-file`: Treat hash argument as a path to a digest text file.
- `--watch`: Wait for a 1.5 second quiet window before hashing active downloads.
- `--gui`: Launch `hasher.exe` detached and exit immediately.
- `--json`: Output structured JSON (picker prompt output moves to `stderr`).
- `--no-color`, `--pause`, `-q` / `--quiet`: Formatting and scripting flags.

Exit codes: `0` on match or clean compute/cancel, `1` on mismatch, `2` on invalid input or I/O error.

## Windows Explorer Context Menu

Installing adds two right-click entries for files in Windows Explorer:

- **Verify Hash with Hasher** (`hashcheck.exe --interactive "%1"`): Auto-detects a hash on your clipboard or lets you paste one or pick a `.txt` hash file.
- **Get Hash with Hasher** (`hashcheck.exe --get-hash "%1"`): Computes a chosen hash (`Enter` for `SHA-256`) or all 7 hashes (`A`), copies to clipboard, and pauses.

## Development

```powershell
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```
