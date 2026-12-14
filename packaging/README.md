# Hyperdrive CLI Multi-Channel Packaging Manifests

Staged release manifests for distributing `hyp` (`hd`, `hgrep`, `hfind`) across macOS, Windows, and Linux package managers ready for release tag `v0.1.0` tarball and SHA-256 digest stamping.

## 1. Included Manifests

| # | Channel | File | Binaries & Symlinks | Post-Install Setup |
|---|---|---|---|---|
| 1 | Homebrew Formula (macOS/Linux) | `homebrew/Formula/hyp.rb` | `hyp`, `hd`, `hgrep`, `hfind` | `hyp --setup --agents` / `hyp --revert` |
| 2 | Homebrew Cask (macOS Desktop) | `homebrew/Casks/fastfinder.rb` | `FastFinder.app`, `hyp`, `hd`, `hgrep`, `hfind`, `hyperdrive-mcp` | `hyp --setup --agents` / `hyp --doctor` |
| 3 | Scoop Bucket (Windows 11) | `scoop/hyp.json` | `hyp.exe`, `hd`, `hgrep`, `hfind` (MIT thin CLI from `hyperdrive-cli`; daemon/MCP bundled via FastFinder) | `hyp --setup --agents` / `hyp --revert` |
| 4 | Arch Linux / Omarchy AUR | `aur/PKGBUILD` | `/usr/bin/hyp`, `hd`, `hgrep`, `hfind`, MIT `LICENSE` | `hyp --setup --agents` / `hyp --revert` |

## 2. Release Stamping Checklist

Before publishing to `Mr-Godot/homebrew-tap`, `Mr-Godot/scoop-bucket`, or AUR:

1. Tag and push `v0.1.0` on `Mr-Godot/hyperdrive-cli` (`apps/hd` standalone MIT mirror).
2. Compute exact SHA-256 checksums for:
   - Source tarball `v0.1.0.tar.gz` -> replace `REPLACE_WITH_RELEASE_TARBALL_SHA256` in `homebrew/Formula/hyp.rb` and `SKIP` in `aur/PKGBUILD`.
   - Signed universal macOS DMG -> replace `REPLACE_WITH_RELEASE_DMG_SHA256` in `homebrew/Casks/fastfinder.rb`.
   - Signed Windows x86_64 release zip -> replace `REPLACE_WITH_RELEASE_ZIP_SHA256` in `scoop/hyp.json`.
3. Re-verify syntax before publishing:
   - `ruby -c homebrew/Formula/hyp.rb homebrew/Casks/fastfinder.rb`
   - `python3 -m json.tool scoop/hyp.json > /dev/null`
   - `bash -n aur/PKGBUILD`
4. Direct local installs continue to work via `install.sh` (macOS/Linux) and `install.ps1` (Windows) in `Mr-Godot/hyperdrive-cli`.
