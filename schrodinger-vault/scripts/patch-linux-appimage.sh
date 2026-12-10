#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <input.AppImage> <output.AppImage>" >&2
  exit 1
fi

INPUT_APPIMAGE="$(realpath "$1")"
OUTPUT_APPIMAGE="$(realpath -m "$2")"

CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/tauri"
REPACK_TOOL=""
REPACK_KIND=""

if [ -n "${LINUXDEPLOY_PLUGIN_APPIMAGE:-}" ] && [ -f "${LINUXDEPLOY_PLUGIN_APPIMAGE}" ]; then
  REPACK_TOOL="${LINUXDEPLOY_PLUGIN_APPIMAGE}"
  REPACK_KIND="linuxdeploy-plugin-appimage"
elif command -v appimagetool >/dev/null 2>&1; then
  REPACK_TOOL="$(command -v appimagetool)"
  REPACK_KIND="appimagetool"
elif [ -d "${CACHE_DIR}" ]; then
  shopt -s nullglob
  for candidate in \
    "${CACHE_DIR}"/linuxdeploy-plugin-appimage*.AppImage \
    "${CACHE_DIR}"/appimagetool*.AppImage; do
    if [ -f "${candidate}" ]; then
      chmod +x "${candidate}"
      REPACK_TOOL="${candidate}"
      case "$(basename "${candidate}")" in
        appimagetool*) REPACK_KIND="appimagetool" ;;
        *) REPACK_KIND="linuxdeploy-plugin-appimage" ;;
      esac
      break
    fi
  done
  shopt -u nullglob
fi

if [ -z "${REPACK_TOOL}" ]; then
  echo "Could not locate linuxdeploy-plugin-appimage or appimagetool in PATH or ${CACHE_DIR}" >&2
  ls -la "${CACHE_DIR}" 2>&1 >&2 || true
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

(
  cd "${WORK_DIR}"
  APPIMAGE_EXTRACT_AND_RUN=1 "${INPUT_APPIMAGE}" --appimage-extract >/dev/null
)

APPDIR="${WORK_DIR}/squashfs-root"
mkdir -p "${APPDIR}/usr/lib/fallback" "${APPDIR}/apprun-hooks"

# Move bundled libwayland-* into a fallback directory so they do not shadow
# host Wayland libraries and crash host EGL/GPU drivers (such as NVIDIA
# libnvidia-egl-wayland2 or newer Mesa on Arch/Fedora/Ubuntu 24.04+).
shopt -s nullglob
WAYLAND_LIBS=("${APPDIR}"/usr/lib/libwayland-*.so*)
if [ "${#WAYLAND_LIBS[@]}" -gt 0 ]; then
  mv "${WAYLAND_LIBS[@]}" "${APPDIR}/usr/lib/fallback/"
fi
shopt -u nullglob

cat <<'EOF' > "${APPDIR}/apprun-hooks/wayland-compat.sh"
#! /usr/bin/env bash

# Prefer host libwayland-* for ABI compatibility with host GPU/EGL drivers;
# fall back to bundled copies only on minimal X11-only hosts without Wayland.
if ! ldconfig -p 2>/dev/null | grep -q 'libwayland-client\.so\.0'; then
  export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:+${LD_LIBRARY_PATH}:}${APPDIR}/usr/lib/fallback"
fi

# linuxdeploy-plugin-gtk forces GDK_BACKEND=x11. On pure-Wayland sessions
# without XWayland (DISPLAY unset), switch to native Wayland instead of failing.
if [ -z "${DISPLAY:-}" ] && [ -n "${WAYLAND_DISPLAY:-}" ]; then
  export GDK_BACKEND=wayland
fi
EOF
chmod +x "${APPDIR}/apprun-hooks/wayland-compat.sh"

# Source our hook right before AppRun executes AppRun.wrapped.
if ! grep -q 'wayland-compat.sh' "${APPDIR}/AppRun"; then
  python3 - "${APPDIR}/AppRun" <<'PY'
from pathlib import Path
import sys

apprun = Path(sys.argv[1])
content = apprun.read_text()
hook_line = 'source "$this_dir"/apprun-hooks/"wayland-compat.sh"\n\n'
needle = 'exec "$this_dir"/AppRun.wrapped'
if needle not in content:
    raise SystemExit(f"Unexpected AppRun layout: missing {needle!r}")
apprun.write_text(content.replace(needle, hook_line + needle, 1))
PY
fi

# Ensure world-readable/traversable permissions inside AppDir (required by appimagetool
# after --appimage-extract creates 0700 directories).
chmod -R a+rX "${APPDIR}"

mkdir -p "$(dirname "${OUTPUT_APPIMAGE}")"
if [ "${REPACK_KIND}" = "appimagetool" ]; then
  APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 "${REPACK_TOOL}" "${APPDIR}" "${OUTPUT_APPIMAGE}"
else
  APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 OUTPUT="${OUTPUT_APPIMAGE}" \
    "${REPACK_TOOL}" --appdir "${APPDIR}"
fi
chmod +x "${OUTPUT_APPIMAGE}"
