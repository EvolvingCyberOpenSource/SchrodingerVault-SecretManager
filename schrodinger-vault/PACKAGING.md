# Packaging the secret manager

These are maintainer instructions, not evidence that a signed installer has already been released. The current configuration uses the development identity `com.evolvingcyber.svdev` and the product name `Schrodinger Secrets Dev`.

## Build on macOS

Install the [documented prerequisites](../docs/GETTING_STARTED.md#1-install-the-build-tools). From this application folder:

```sh
npm ci
npm run build:mac
```

If both Homebrew Rust and rustup are installed, Tauri's subprocesses may select a compiler without the cross-compilation targets. For a universal build, select the rustup compiler explicitly. The paths below are resolved from your own rustup installation, not a developer's home folder:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
RUSTC="$(rustup which rustc)" RUSTDOC="$(rustup which rustdoc)" npm run build:mac:universal
```

For distribution signing, supply `APPLE_SIGNING_IDENTITY` with the installed Developer ID Application identity. Keep notarization credentials in Keychain or an appropriate secret store, never in source files.

Tauri places bundles under `src-tauri/target/release/bundle/`. Building a package does not automatically establish a trusted signature or notarization. Do not tell users to disable macOS security protections.

The optional `build:mac:universal` script targets both Apple Silicon and Intel. It requires the corresponding Rust targets and compatible native dependencies, and must be verified on both architectures before claiming support.

## Build on Linux (AppImage)

On Ubuntu/Debian-based systems, install Tauri v2 and `liboqs` build dependencies:

```sh
sudo apt-get update
sudo apt-get install -y \
  libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev \
  libssl-dev libayatana-appindicator3-dev librsvg2-dev patchelf \
  cmake clang libclang-dev pkg-config
```

Then from `schrodinger-vault`:

```sh
npm ci
APPIMAGE_EXTRACT_AND_RUN=1 npm run tauri -- build --bundles appimage
bash scripts/patch-linux-appimage.sh \
  src-tauri/target/release/bundle/appimage/*.AppImage \
  ./SchrodingerVault-x86_64.AppImage
```

`scripts/patch-linux-appimage.sh` moves bundled `libwayland-*` into a fallback library path (so host GPU/EGL drivers such as NVIDIA `egl-wayland2` and newer Mesa on Arch/Fedora/Ubuntu 24.04+ stay ABI-compatible, while minimal X11-only hosts still fall back cleanly) and enables native Wayland when `DISPLAY` is unset.

## Automated builds and releases (CI)

`.github/workflows/build-release.yml` builds, tests, and packages all three desktop platforms on every push and pull request:

| Job | Runner | Tests | Output |
| --- | --- | --- | --- |
| Linux | `ubuntu-22.04` | Rust unit + IPC integration tests, AppImage layout/`ldd` checks | `SchrodingerVault-<version>-<sha>-linux-x86_64.AppImage` |
| macOS | `macos-latest` | Rust unit + IPC integration tests, universal-binary and code-signature checks, launch + live IPC smoke test | `SchrodingerVault-<version>-<sha>-macos-universal.dmg` |
| Windows | `windows-latest` | Rust unit tests, launch smoke test | `SchrodingerVault-<version>-<sha>-windows-x64-setup.exe` and `.msi` |

Every package is uploaded as a workflow artifact with a SHA-256 checksum. On every push to `main` (or a manual run with **publish_release** checked), a publish job:

1. Creates a new GitHub **pre-release** with an auto-incremented tag `v<version>-build.N` (the highest existing build number for the current `tauri.conf.json` version plus one; a version bump restarts at `build.1`; re-running a workflow reuses that commit's tag). Pre-releases never replace the repository's "Latest" release.
2. Refreshes a rolling `dev-latest` pre-release whose download links never change, for example `https://github.com/<owner>/<repo>/releases/download/dev-latest/SchrodingerVault-linux-x86_64.AppImage` (also `-macos-universal.dmg`, `-windows-x64-setup.exe`, `-windows-x64.msi`).

macOS signing is optional and driven by repository secrets: with `APPLE_CERTIFICATE` (base64 `.p12`), `APPLE_CERTIFICATE_PASSWORD`, and optionally `APPLE_SIGNING_IDENTITY`, the app is signed with Developer ID; adding `APPLE_ID`, `APPLE_PASSWORD` (app-specific password), and `APPLE_TEAM_ID` also notarizes and staples both the app and the DMG. Without these secrets the macOS build is only ad-hoc signed, and the release notes say it is not for distribution. Windows installers are not code-signed yet.

On Linux, the vault data directory and IPC socket follow XDG paths (`$XDG_DATA_HOME/com.evolvingcyber.svdev`, falling back to `$XDG_RUNTIME_DIR` for the IPC socket if the data path exceeds Unix `SUN_LEN`). If your distribution does not ship `libfuse2`, launch the AppImage with `--appimage-extract-and-run`.

Windows installers are built and launch-tested in CI, but the secret-manager IPC workflow has not been implemented on Windows yet (the IPC module is Unix-only). A successful package build alone is not proof of full platform validation.

## Before a public binary release

- Review the development app identity and decide how releases will avoid conflicts with existing vaults.
- Perform a clean-machine build and first-run test on each supported macOS architecture.
- Test create, unlock, save, lock, and approved-client access using disposable test data.
- Verify release-build capabilities and security settings. The current Tauri configuration has a null content security policy; production hardening remains necessary.
- Sign and notarize the release artifact, then verify the downloaded artifact on another Mac.
- Publish version-specific installation instructions, checksums, and release notes.
- Review licensing, dependency notices, security reporting, and included files before making the repository public.

The repository does not contain signing credentials. Do not add them to source control. See [Tauri's macOS signing documentation](https://v2.tauri.app/distribute/sign/macos/) for the release workflow.

The [Mac installation guide](../docs/MAC_INSTALL.md) is for end users once a package's checks are complete. Keep unverified packages in a draft release and record outstanding checks in its notes.
