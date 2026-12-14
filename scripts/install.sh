#!/usr/bin/env bash
# Install Hasher binaries, desktop entry, icon, and Linux file manager context menus.
# Usage: ./scripts/install.sh [--user | --system] [--skip-build] [--check-deps] [--help]
# Exit codes: 0 = success, 1 = runtime/dependency error, 2 = invalid arguments.

set -Eeuo pipefail
if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
    shopt -s inherit_errexit
fi
IFS=$'\n\t'

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
readonly REPO_ROOT
readonly CONFIG_PATH="${SCRIPT_DIR}/linux-config.json"
readonly PATH_MARKER_START="# >>> hasher PATH >>>"
readonly PATH_MARKER_END="# <<< hasher PATH <<<"

TMP_DIR=""
SCOPE=""
SKIP_BUILD=0
CHECK_DEPS_ONLY=0

cleanup() {
    local exit_code=$?
    trap - ERR
    if [[ -n "${TMP_DIR:-}" && -d "${TMP_DIR}" ]]; then
        rm -rf -- "${TMP_DIR}"
    fi
    return "${exit_code}"
}

on_error() {
    local line="$1"
    local code="$2"
    printf '[ERROR] %s failed at line %s (exit %s)\n' "${SCRIPT_NAME}" "${line}" "${code}" >&2
}

trap cleanup EXIT
trap 'on_error "${LINENO}" "$?"' ERR

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_error() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Install Hasher binaries, desktop entry, icon, and file-manager context menus
driven by scripts/linux-config.json.

Options:
  --user         Install for current user (~/.local/bin, ~/.local/share) [default]
  --system       Install system-wide (/usr/local/bin, /usr/share); requires root/sudo
  --skip-build   Skip 'cargo build --release --locked' and use existing target/release binaries
  --check-deps   Run preflight dependency and file-manager detection checks, then exit
  -h, --help     Show this help message and exit

Examples:
  ./scripts/${SCRIPT_NAME}
  ./scripts/${SCRIPT_NAME} --skip-build
  sudo ./scripts/${SCRIPT_NAME} --system
  ./scripts/${SCRIPT_NAME} --check-deps

Exit codes:
  0  Success
  1  Missing dependency, build failure, or permission/install error
  2  Invalid command-line usage
EOF
}

parse_args() {
    while (( $# > 0 )); do
        case "$1" in
            --user)
                if [[ "${SCOPE}" == "system" ]]; then
                    log_error "Cannot combine --user and --system."
                    exit 2
                fi
                SCOPE="user"
                ;;
            --system)
                if [[ "${SCOPE}" == "user" ]]; then
                    log_error "Cannot combine --user and --system."
                    exit 2
                fi
                SCOPE="system"
                ;;
            --skip-build)
                SKIP_BUILD=1
                ;;
            --check-deps)
                CHECK_DEPS_ONLY=1
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            --)
                shift
                if (( $# > 0 )); then
                    log_error "Unexpected positional arguments: $*"
                    exit 2
                fi
                break
                ;;
            *)
                log_error "Unknown option: $1"
                usage >&2
                exit 2
                ;;
        esac
        shift
    done

    if [[ -z "${SCOPE}" ]]; then
        SCOPE="user"
    fi
}

has_nautilus_python() {
    local found=1
    if (
        shopt -s nullglob
        local -a candidates=(
            /usr/lib/nautilus/extensions-*/libnautilus-python.so
            /usr/lib64/nautilus/extensions-*/libnautilus-python.so
            /usr/lib/*-linux-gnu/nautilus/extensions-*/libnautilus-python.so
            /usr/local/lib/nautilus/extensions-*/libnautilus-python.so
        )
        (( ${#candidates[@]} > 0 ))
    ); then
        found=0
    fi

    if (( found == 0 )); then
        return 0
    fi

    if command -v python3 >/dev/null 2>&1; then
        python3 - <<'PY' >/dev/null 2>&1 && return 0 || true
import gi
for ver in ("4.0", "3.0"):
    try:
        gi.require_version("Nautilus", ver)
        from gi.repository import Nautilus  # noqa: F401
        raise SystemExit(0)
    except Exception:
        pass
raise SystemExit(1)
PY
    fi

    return 1
}

run_preflight_checks() {
    local missing_required=0
    local missing_build_headers=0

    printf 'Hasher Linux preflight check:\n'

    if command -v python3 >/dev/null 2>&1; then
        printf '  [OK]   python3: %s\n' "$(python3 --version 2>&1)"
    else
        printf '  [MISS] python3 (required to parse scripts/linux-config.json)\n'
        missing_required=1
    fi

    if command -v cargo >/dev/null 2>&1; then
        printf '  [OK]   cargo: %s\n' "$(cargo --version 2>&1)"
    elif (( SKIP_BUILD == 1 )); then
        printf '  [INFO] cargo: not found (ok with --skip-build)\n'
    else
        printf '  [MISS] cargo (required to build unless --skip-build is passed)\n'
        missing_required=1
    fi

    if command -v pkg-config >/dev/null 2>&1; then
        printf '  [OK]   pkg-config: %s\n' "$(pkg-config --version 2>&1)"
        local -a gui_libs=("wayland-client" "x11" "xi" "xcursor" "xrandr" "xkbcommon" "dbus-1")
        local lib
        for lib in "${gui_libs[@]}"; do
            if pkg-config --exists "${lib}" 2>/dev/null; then
                printf '  [OK]   dev lib: %s\n' "${lib}"
            else
                printf '  [WARN] dev lib missing (for cargo build): %s\n' "${lib}"
                missing_build_headers=1
            fi
        done
        if pkg-config --exists gl 2>/dev/null || pkg-config --exists egl 2>/dev/null; then
            printf '  [OK]   dev lib: gl/egl\n'
        else
            printf '  [WARN] dev lib missing (for cargo build): gl or egl\n'
            missing_build_headers=1
        fi
    else
        printf '  [WARN] pkg-config: not found (build header checks skipped)\n'
        missing_build_headers=1
    fi

    if (( missing_build_headers == 1 )); then
        printf '\nBuild header hints (if cargo build fails):\n'
        printf '  Debian/Ubuntu: sudo apt install build-essential pkg-config libx11-dev libxi-dev libxcursor-dev libxrandr-dev libxkbcommon-dev libwayland-dev libgl-dev libegl-dev libdbus-1-dev libgtk-3-dev\n'
        printf '  Fedora:        sudo dnf install gcc pkgconf-pkg-config libX11-devel libXi-devel libXcursor-devel libXrandr-devel libxkbcommon-devel wayland-devel mesa-libGL-devel mesa-libEGL-devel dbus-devel gtk3-devel\n'
        printf '  Arch:          sudo pacman -S base-devel pkgconf libx11 libxi libxcursor libxrandr libxkbcommon wayland libglvnd dbus gtk3\n'
    fi

    printf '\nDetected file managers:\n'
    local fm_found=0
    local fm
    for fm in nautilus dolphin thunar nemo; do
        if command -v "${fm}" >/dev/null 2>&1; then
            fm_found=1
            if [[ "${fm}" == "nautilus" ]]; then
                if has_nautilus_python; then
                    printf '  [OK]   nautilus (nautilus-python detected -> native extension)\n'
                else
                    printf '  [OK]   nautilus (nautilus-python absent -> fallback scripts)\n'
                fi
            else
                printf '  [OK]   %s\n' "${fm}"
            fi
        else
            printf '  [--]   %s (not installed)\n' "${fm}"
        fi
    done
    if (( fm_found == 0 )); then
        printf '  [INFO] No supported file manager detected on PATH.\n'
    fi

    return "${missing_required}"
}

resolve_target_user_home() {
    local user_name="$1"
    python3 - "$user_name" <<'PY'
import pwd, sys
entry = pwd.getpwnam(sys.argv[1])
print(f"{entry.pw_dir}\t{entry.pw_uid}\t{entry.pw_gid}")
PY
}

chown_if_sudo_user() {
    local path="$1"
    if [[ -n "${TARGET_UID:-}" && -n "${TARGET_GID:-}" && "${EUID}" -eq 0 ]]; then
        chown -R "${TARGET_UID}:${TARGET_GID}" -- "${path}"
    fi
}

mkdir_for_target_user() {
    local dir="$1"
    if [[ -d "${dir}" ]]; then
        return 0
    fi
    local -a missing=()
    local cur="${dir}"
    while [[ ! -d "${cur}" && "${cur}" != "/" && "${cur}" != "." ]]; do
        missing+=("${cur}")
        cur="$(dirname -- "${cur}")"
    done
    mkdir -p -- "${dir}"
    if [[ -n "${TARGET_UID:-}" && -n "${TARGET_GID:-}" && "${EUID}" -eq 0 ]]; then
        local created
        for created in "${missing[@]}"; do
            chown "${TARGET_UID}:${TARGET_GID}" -- "${created}"
        done
    fi
}

validate_config() {
    python3 - "${CONFIG_PATH}" <<'PY'
import json
import re
import sys

config_path = sys.argv[1]
try:
    with open(config_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
except FileNotFoundError:
    raise SystemExit(f"Configuration file not found: {config_path}")
except json.JSONDecodeError as exc:
    raise SystemExit(f"Invalid JSON in {config_path}: {exc}")

def req_str(obj, key, ctx, single_segment=False):
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise SystemExit(f"Invalid config in {config_path}: missing/empty string '{ctx}.{key}'")
    val = val.strip()
    if any(ch in val for ch in ("\n", "\r", "\0")):
        raise SystemExit(f"Invalid config in {config_path}: '{ctx}.{key}' must not contain newlines or NUL")
    if single_segment and (val in (".", "..") or re.search(r'[\\/:*?"<>|]', val)):
        raise SystemExit(f"Invalid config in {config_path}: '{ctx}.{key}' must be a single path segment (got {val!r})")
    return val

binaries = cfg.get("binaries")
if not isinstance(binaries, list) or not binaries:
    raise SystemExit(f"Invalid config in {config_path}: 'binaries' must be a non-empty list")
for i, b in enumerate(binaries):
    if not isinstance(b, str) or not b.strip() or b.strip() in (".", "..") or "/" in b:
        raise SystemExit(f"Invalid config in {config_path}: invalid binaries[{i}]")

de = cfg.get("desktopEntry")
if not isinstance(de, dict):
    raise SystemExit(f"Invalid config in {config_path}: missing 'desktopEntry'")
req_str(de, "appId", "desktopEntry", single_segment=True)
req_str(de, "name", "desktopEntry")
req_str(de, "comment", "desktopEntry")
req_str(de, "iconName", "desktopEntry", single_segment=True)
req_str(de, "targetBinary", "desktopEntry", single_segment=True)
cats = de.get("categories")
if not isinstance(cats, list) or not cats or not all(isinstance(c, str) and c.strip() for c in cats):
    raise SystemExit(f"Invalid config in {config_path}: 'desktopEntry.categories' must be a non-empty string list")

verbs = cfg.get("contextMenuVerbs")
if not isinstance(verbs, list) or not verbs:
    raise SystemExit(f"Invalid config in {config_path}: 'contextMenuVerbs' must be a non-empty list")
for i, v in enumerate(verbs):
    if not isinstance(v, dict):
        raise SystemExit(f"Invalid config in {config_path}: contextMenuVerbs[{i}] must be an object")
    ctx = f"contextMenuVerbs[{i}]"
    req_str(v, "keyName", ctx, single_segment=True)
    req_str(v, "slug", ctx, single_segment=True)
    req_str(v, "label", ctx, single_segment=True)
    req_str(v, "commandBinary", ctx, single_segment=True)
    req_str(v, "iconName", ctx, single_segment=True)
    req_str(v, "arguments", ctx)
PY
}

config_get_binaries() {
    python3 - "${CONFIG_PATH}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
for b in cfg["binaries"]:
    print(b.strip())
PY
}

config_get_desktop_field() {
    local field="$1"
    python3 - "${CONFIG_PATH}" "${field}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
val = cfg["desktopEntry"][sys.argv[2]]
if isinstance(val, list):
    print(";".join(x.strip() for x in val) + ";")
else:
    print(val.strip())
PY
}

ensure_user_path_entry() {
    local bin_dir="$1"
    local profile_file="$2"
    local normalized_bin="${bin_dir%/}"
    if [[ "${normalized_bin}" == *[$'\n\r"$`\\']* ]]; then
        log_error "Refusing unsafe characters in bin_dir path: ${normalized_bin}"
        exit 1
    fi
    local in_path=0
    local entry

    local -a path_parts=()
    IFS=':' read -r -a path_parts <<< "${PATH:-}"
    for entry in "${path_parts[@]}"; do
        if [[ "${entry%/}" == "${normalized_bin}" ]]; then
            in_path=1
            break
        fi
    done

    if (( in_path == 1 )); then
        PATH_STATUS="Already present (${bin_dir})"
        return 0
    fi

    if [[ -f "${profile_file}" ]] && grep -Fq "${PATH_MARKER_START}" "${profile_file}"; then
        PATH_STATUS="Already configured in ${profile_file}; reload shell to apply"
        PATH_NEEDS_RELOAD=1
        return 0
    fi

    local do_append=1
    if [[ -t 0 ]]; then
        local reply=""
        printf '\n%s is not in PATH.\n' "${bin_dir}"
        read -r -p "Append guarded PATH block to ${profile_file}? [Y/n] " reply || true
        if [[ "${reply}" =~ ^[Nn]([Oo])?$ ]]; then
            do_append=0
        fi
    fi

    if (( do_append == 1 )); then
        mkdir -p -- "$(dirname -- "${profile_file}")"
        if [[ -f "${profile_file}" && -s "${profile_file}" ]]; then
            printf '\n' >> "${profile_file}"
        fi
        cat >> "${profile_file}" <<EOF
${PATH_MARKER_START}
case ":\${PATH}:" in
    *:"${bin_dir}":*) ;;
    *) export PATH="${bin_dir}:\${PATH}" ;;
esac
${PATH_MARKER_END}
EOF
        PATH_STATUS="Added to ${profile_file}"
        PATH_NEEDS_RELOAD=1
    else
        PATH_STATUS="Skipped (not in PATH; add '${bin_dir}' manually)"
        PATH_NEEDS_RELOAD=1
    fi
}

write_desktop_entry() {
    local desktop_path="$1"
    local bin_dir="$2"

    mkdir -p -- "$(dirname -- "${desktop_path}")"
    python3 - "${CONFIG_PATH}" "${desktop_path}" "${bin_dir}" <<'PY'
import json
import os
import sys

cfg_path, out_path, bin_dir = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cfg_path, "r", encoding="utf-8") as fh:
    de = json.load(fh)["desktopEntry"]

exec_bin = os.path.join(bin_dir, de["targetBinary"].strip())
cats = ";".join(c.strip() for c in de["categories"]) + ";"
content = (
    "[Desktop Entry]\n"
    "Type=Application\n"
    "Version=1.0\n"
    f"Name={de['name'].strip()}\n"
    f"Comment={de['comment'].strip()}\n"
    f'Exec="{exec_bin}" -- %F\n'
    f"Icon={de['iconName'].strip()}\n"
    "Terminal=false\n"
    f"Categories={cats}\n"
    "StartupNotify=true\n"
)
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(content)
os.chmod(out_path, 0o644)
PY
}

install_nautilus_menus() {
    local bin_dir="$1"
    local ext_dir="$2"
    local scripts_dir="$3"

    if has_nautilus_python; then
        mkdir -p -- "${ext_dir}"
        local ext_path="${ext_dir}/hasher_menu.py"
        python3 - "${CONFIG_PATH}" "${ext_path}" "${bin_dir}" <<'PY'
import json
import os
import sys

cfg_path, out_path, bin_dir = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cfg_path, "r", encoding="utf-8") as fh:
    cfg = json.load(fh)

verbs = []
for v in cfg["contextMenuVerbs"]:
    verbs.append({
        "keyName": v["keyName"].strip(),
        "label": v["label"].strip(),
        "binary": os.path.join(bin_dir, v["commandBinary"].strip()),
        "iconName": v["iconName"].strip(),
        "arguments": v["arguments"].strip(),
    })

template = '''"""Hasher context menu extension for Nautilus (GNOME Files)."""

import shlex
import subprocess

import gi

for _ver in ("4.0", "3.0"):
    try:
        gi.require_version("Nautilus", _ver)
        break
    except Exception:
        pass

from gi.repository import Gio, GObject, Nautilus  # noqa: E402

VERBS = __VERBS_JSON__


def _extract_paths(files):
    paths = []
    for file_info in files:
        location = file_info.get_location()
        if location is None:
            continue
        path = location.get_path()
        if path:
            paths.append(path)
    return paths


def _spawn_detached(cmd):
    try:
        Gio.Subprocess.new(cmd, Gio.SubprocessFlags.NONE)
    except Exception:
        subprocess.Popen(
            cmd,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


class HasherMenuProvider(GObject.GObject, Nautilus.MenuProvider):
    """Provides top-level Hasher context menu items in Nautilus."""

    def _on_activate(self, _menu, verb, paths):
        cmd = [verb["binary"], *shlex.split(verb["arguments"]), "--", *paths]
        _spawn_detached(cmd)

    def get_file_items(self, *args):
        # Nautilus 3 passes (self, window, files); Nautilus 4 passes (self, files).
        files = args[-1] if args else []
        paths = _extract_paths(files)
        if not paths:
            return []

        items = []
        for verb in VERBS:
            item = Nautilus.MenuItem(
                name=f"Hasher::{verb['keyName']}",
                label=verb["label"],
                tip=verb["label"],
                icon=verb["iconName"],
            )
            item.connect("activate", self._on_activate, verb, paths)
            items.append(item)
        return items
'''

rendered = template.replace("__VERBS_JSON__", json.dumps(verbs, indent=4))
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(rendered)
os.chmod(out_path, 0o644)
PY
        REGISTERED_MENUS+=("Nautilus extension: ${ext_path}")
        return 0
    fi

    if [[ -z "${scripts_dir}" ]]; then
        log_warn "Nautilus detected without nautilus-python, and no target user home resolved under --system; skipping Nautilus scripts."
        return 0
    fi

    mkdir_for_target_user "${scripts_dir}"
    python3 - "${CONFIG_PATH}" "${scripts_dir}" "${bin_dir}" <<'PY'
import json
import os
import shlex
import sys

cfg_path, scripts_dir, bin_dir = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cfg_path, "r", encoding="utf-8") as fh:
    verbs = json.load(fh)["contextMenuVerbs"]

for v in verbs:
    label = v["label"].strip()
    binary = os.path.join(bin_dir, v["commandBinary"].strip())
    args = " ".join(shlex.quote(a) for a in shlex.split(v["arguments"]))
    script_path = os.path.join(scripts_dir, label)
    script = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "paths=()\n"
        'if [[ -n "${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}" ]]; then\n'
        "    while IFS= read -r line; do\n"
        '        [[ -n "${line}" ]] && paths+=("${line}")\n'
        '    done <<< "${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS}"\n'
        "fi\n"
        'if (( ${#paths[@]} == 0 )) && (( $# > 0 )); then\n'
        '    paths=("$@")\n'
        "fi\n"
        "if (( ${#paths[@]} == 0 )); then\n"
        "    exit 0\n"
        "fi\n"
        f'nohup {shlex.quote(binary)} {args} -- "${{paths[@]}}" >/dev/null 2>&1 &\n'
    )
    with open(script_path, "w", encoding="utf-8") as fh:
        fh.write(script)
    os.chmod(script_path, 0o755)
PY
    chown_if_sudo_user "${scripts_dir}"
    REGISTERED_MENUS+=("Nautilus scripts (fallback): ${scripts_dir}")
}

install_dolphin_menus() {
    local bin_dir="$1"
    local kio_dir="$2"
    local kservices5_dir="$3"
    local app_id="$4"

    local kio_file="${kio_dir}/${app_id}.desktop"
    mkdir -p -- "${kio_dir}"
    python3 - "${CONFIG_PATH}" "${kio_file}" "${bin_dir}" "0" <<'PY'
import json
import os
import sys

cfg_path, out_path, bin_dir, include_service_types = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
with open(cfg_path, "r", encoding="utf-8") as fh:
    verbs = json.load(fh)["contextMenuVerbs"]

action_ids = ";".join(v["keyName"].strip() for v in verbs) + ";"
lines = [
    "[Desktop Entry]",
    "Type=Service",
]
if include_service_types:
    lines.append("X-KDE-ServiceTypes=KonqPopupMenu/Plugin")
lines.extend([
    "MimeType=all/all;",
    f"Actions={action_ids}",
    "X-KDE-Priority=TopLevel",
    "",
])

for v in verbs:
    exec_bin = os.path.join(bin_dir, v["commandBinary"].strip())
    lines.extend([
        f"[Desktop Action {v['keyName'].strip()}]",
        f"Name={v['label'].strip()}",
        f"Icon={v['iconName'].strip()}",
        f'Exec="{exec_bin}" {v["arguments"].strip()} -- %F',
        "",
    ])

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))
os.chmod(out_path, 0o644)
PY
    REGISTERED_MENUS+=("Dolphin KIO service menu: ${kio_file}")

    if [[ -d "${kservices5_dir}" ]]; then
        local kf5_file="${kservices5_dir}/${app_id}.desktop"
        python3 - "${CONFIG_PATH}" "${kf5_file}" "${bin_dir}" "1" <<'PY'
import json
import os
import sys

cfg_path, out_path, bin_dir, include_service_types = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
with open(cfg_path, "r", encoding="utf-8") as fh:
    verbs = json.load(fh)["contextMenuVerbs"]

action_ids = ";".join(v["keyName"].strip() for v in verbs) + ";"
lines = [
    "[Desktop Entry]",
    "Type=Service",
]
if include_service_types:
    lines.append("X-KDE-ServiceTypes=KonqPopupMenu/Plugin")
lines.extend([
    "MimeType=all/all;",
    f"Actions={action_ids}",
    "X-KDE-Priority=TopLevel",
    "",
])

for v in verbs:
    exec_bin = os.path.join(bin_dir, v["commandBinary"].strip())
    lines.extend([
        f"[Desktop Action {v['keyName'].strip()}]",
        f"Name={v['label'].strip()}",
        f"Icon={v['iconName'].strip()}",
        f'Exec="{exec_bin}" {v["arguments"].strip()} -- %F',
        "",
    ])

with open(out_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))
os.chmod(out_path, 0o644)
PY
        REGISTERED_MENUS+=("Dolphin KF5 service menu: ${kf5_file}")
    fi
}

install_nemo_menus() {
    local bin_dir="$1"
    local nemo_dir="$2"

    mkdir -p -- "${nemo_dir}"
    local created_list
    created_list="$(python3 - "${CONFIG_PATH}" "${nemo_dir}" "${bin_dir}" <<'PY'
import json
import os
import sys

cfg_path, nemo_dir, bin_dir = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cfg_path, "r", encoding="utf-8") as fh:
    verbs = json.load(fh)["contextMenuVerbs"]

for v in verbs:
    slug = v["slug"].strip()
    action_path = os.path.join(nemo_dir, f"{slug}.nemo_action")
    exec_bin = os.path.join(bin_dir, v["commandBinary"].strip())
    content = (
        "[Nemo Action]\n"
        f"Name={v['label'].strip()}\n"
        f"Comment={v['label'].strip()}\n"
        f'Exec="{exec_bin}" {v["arguments"].strip()} -- %F\n'
        f"Icon-Name={v['iconName'].strip()}\n"
        "Selection=any\n"
        "Extensions=any;\n"
    )
    with open(action_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(action_path, 0o644)
    print(action_path)
PY
)"
    local p
    while IFS= read -r p; do
        [[ -n "${p}" ]] && REGISTERED_MENUS+=("Nemo action: ${p}")
    done <<< "${created_list}"
}

install_thunar_menus() {
    local bin_dir="$1"
    local uca_path="$2"

    if [[ -z "${uca_path}" ]]; then
        log_warn "Thunar detected, and no target user home resolved under --system; skipping per-user Thunar uca.xml."
        return 0
    fi

    local uca_dir
    uca_dir="$(dirname -- "${uca_path}")"
    mkdir_for_target_user "${uca_dir}"

    python3 - "${CONFIG_PATH}" "${uca_path}" "${bin_dir}" <<'PY'
import json
import os
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET

cfg_path, uca_path, bin_dir = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cfg_path, "r", encoding="utf-8") as fh:
    verbs = json.load(fh)["contextMenuVerbs"]

if os.path.exists(uca_path):
    bak_path = f"{uca_path}.bak"
    if os.path.islink(bak_path):
        os.unlink(bak_path)
    shutil.copy2(uca_path, bak_path)
    try:
        tree = ET.parse(uca_path)
    except ET.ParseError as exc:
        raise SystemExit(f"Failed to parse existing Thunar config {uca_path}: {exc} (backup saved at {uca_path}.bak)")
    root = tree.getroot()
    if root.tag != "actions":
        raise SystemExit(f"Unexpected root tag <{root.tag}> in {uca_path}; expected <actions>")
else:
    root = ET.Element("actions")
    tree = ET.ElementTree(root)

existing_by_id = {}
for action_el in list(root.findall("action")):
    uid_el = action_el.find("unique-id")
    if uid_el is not None and uid_el.text:
        existing_by_id[uid_el.text.strip()] = action_el

def populate_action(action_el, verb, unique_id):
    action_el.clear()
    exec_bin = os.path.join(bin_dir, verb["commandBinary"].strip())
    fields = [
        ("icon", verb["iconName"].strip()),
        ("name", verb["label"].strip()),
        ("submenu", ""),
        ("unique-id", unique_id),
        ("command", f'"{exec_bin}" {verb["arguments"].strip()} -- %F'),
        ("description", verb["label"].strip()),
        ("range", "*"),
        ("patterns", "*"),
    ]
    for tag, text in fields:
        el = ET.SubElement(action_el, tag)
        el.text = text
    for flag_tag in ("directories", "audio-files", "image-files", "other-files", "text-files", "video-files"):
        ET.SubElement(action_el, flag_tag)

for verb in verbs:
    unique_id = f"hasher-{verb['keyName'].strip()}"
    target_el = existing_by_id.get(unique_id)
    if target_el is None:
        target_el = ET.SubElement(root, "action")
    populate_action(target_el, verb, unique_id)

if hasattr(ET, "indent"):
    ET.indent(tree, space="  ")

uca_dir = os.path.dirname(uca_path)
fd, tmp_path = tempfile.mkstemp(prefix=".uca-", suffix=".xml", dir=uca_dir)
try:
    os.close(fd)
    tree.write(tmp_path, encoding="utf-8", xml_declaration=True)
    with open(tmp_path, "a", encoding="utf-8") as fh:
        fh.write("\n")
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, uca_path)
except Exception:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
    raise
PY

    chown_if_sudo_user "${uca_dir}"
    REGISTERED_MENUS+=("Thunar custom actions: ${uca_path}")
}

main() {
    parse_args "$@"

    if [[ ! -f "${CONFIG_PATH}" ]]; then
        log_error "Configuration file not found: ${CONFIG_PATH}"
        exit 1
    fi

    if [[ ! -f "${REPO_ROOT}/Cargo.toml" ]]; then
        log_error "Cargo.toml not found at expected repository root: ${REPO_ROOT}"
        exit 1
    fi

    if (( CHECK_DEPS_ONLY == 1 )); then
        run_preflight_checks
        exit $?
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        log_error "python3 is required to read ${CONFIG_PATH} and configure desktop integration."
        exit 1
    fi

    validate_config

    local target_home=""
    TARGET_UID=""
    TARGET_GID=""

    local bin_dir apps_dir icons_dir kio_dir kservices5_dir nemo_dir nautilus_ext_dir nautilus_scripts_dir thunar_uca=""
    if [[ "${SCOPE}" == "system" ]]; then
        if [[ "${EUID}" -ne 0 ]] && [[ ! -w "/usr/local/bin" || ! -w "/usr/share/applications" ]]; then
            log_error "--system requires root privileges. Re-run with: sudo ./scripts/${SCRIPT_NAME} --system"
            exit 1
        fi
        bin_dir="/usr/local/bin"
        apps_dir="/usr/share/applications"
        icons_dir="/usr/share/icons/hicolor/scalable/apps"
        kio_dir="/usr/share/kio/servicemenus"
        kservices5_dir="/usr/share/kservices5/ServiceMenus"
        nemo_dir="/usr/share/nemo/actions"
        nautilus_ext_dir="/usr/share/nautilus-python/extensions"

        if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
            local user_info
            user_info="$(resolve_target_user_home "${SUDO_USER}")"
            IFS=$'\t' read -r target_home TARGET_UID TARGET_GID <<< "${user_info}"
            nautilus_scripts_dir="${target_home}/.local/share/nautilus/scripts"
            thunar_uca="${target_home}/.config/Thunar/uca.xml"
        else
            nautilus_scripts_dir=""
            thunar_uca=""
        fi
    else
        : "${HOME:?HOME environment variable is not set}"
        target_home="${HOME}"
        local data_home="${XDG_DATA_HOME:-${target_home}/.local/share}"
        local config_home="${XDG_CONFIG_HOME:-${target_home}/.config}"
        bin_dir="${target_home}/.local/bin"
        apps_dir="${data_home}/applications"
        icons_dir="${data_home}/icons/hicolor/scalable/apps"
        kio_dir="${data_home}/kio/servicemenus"
        kservices5_dir="${data_home}/kservices5/ServiceMenus"
        nemo_dir="${data_home}/nemo/actions"
        nautilus_ext_dir="${data_home}/nautilus-python/extensions"
        nautilus_scripts_dir="${data_home}/nautilus/scripts"
        thunar_uca="${config_home}/Thunar/uca.xml"
    fi

    if (( SKIP_BUILD == 0 )); then
        if ! command -v cargo >/dev/null 2>&1; then
            log_error "cargo was not found in PATH. Install Rust or pass --skip-build if release binaries exist."
            exit 1
        fi
        log_info "Building release binaries (cargo build --release --locked)..."
        (
            cd -- "${REPO_ROOT}"
            cargo build --release --locked
        )
    else
        log_info "Skipping build (--skip-build specified)."
    fi

    local release_dir="${REPO_ROOT}/target/release"
    local -a binary_names=()
    mapfile -t binary_names < <(config_get_binaries)

    local bin_name src_path
    for bin_name in "${binary_names[@]}"; do
        src_path="${release_dir}/${bin_name}"
        if [[ ! -f "${src_path}" ]]; then
            log_error "Release binary not found: ${src_path}. Run without --skip-build or run 'cargo build --release' first."
            exit 1
        fi
    done

    mkdir -p -- "${bin_dir}"
    local -a installed_binaries=()
    local dst_path
    for bin_name in "${binary_names[@]}"; do
        src_path="${release_dir}/${bin_name}"
        dst_path="${bin_dir}/${bin_name}"
        install -m 0755 -- "${src_path}" "${dst_path}"
        if [[ ! -x "${dst_path}" ]]; then
            log_error "Failed to verify installed executable: ${dst_path}"
            exit 1
        fi
        installed_binaries+=("${dst_path}")
    done

    PATH_STATUS="System bin directory (${bin_dir})"
    PATH_NEEDS_RELOAD=0
    if [[ "${SCOPE}" == "user" ]]; then
        ensure_user_path_entry "${bin_dir}" "${target_home}/.profile"
    fi

    local app_id icon_name target_binary icon_src icon_dst desktop_path
    app_id="$(config_get_desktop_field "appId")"
    icon_name="$(config_get_desktop_field "iconName")"
    target_binary="$(config_get_desktop_field "targetBinary")"

    if [[ ! -x "${bin_dir}/${target_binary}" ]]; then
        log_error "Configured desktopEntry.targetBinary was not installed: ${bin_dir}/${target_binary}"
        exit 1
    fi

    icon_src="${REPO_ROOT}/assets/${icon_name}.svg"
    if [[ ! -f "${icon_src}" ]]; then
        log_error "Icon asset not found: ${icon_src}"
        exit 1
    fi
    icon_dst="${icons_dir}/${icon_name}.svg"
    mkdir -p -- "${icons_dir}"
    install -m 0644 -- "${icon_src}" "${icon_dst}"

    desktop_path="${apps_dir}/${app_id}.desktop"
    write_desktop_entry "${desktop_path}" "${bin_dir}"

    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -- "${apps_dir}" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        local hicolor_dir
        hicolor_dir="$(cd -- "${icons_dir}/../.." && pwd -P)"
        gtk-update-icon-cache -f -t -- "${hicolor_dir}" >/dev/null 2>&1 || true
    fi

    REGISTERED_MENUS=()
    if command -v nautilus >/dev/null 2>&1; then
        install_nautilus_menus "${bin_dir}" "${nautilus_ext_dir}" "${nautilus_scripts_dir}"
    fi
    if command -v dolphin >/dev/null 2>&1; then
        install_dolphin_menus "${bin_dir}" "${kio_dir}" "${kservices5_dir}" "${app_id}"
    fi
    if command -v nemo >/dev/null 2>&1; then
        install_nemo_menus "${bin_dir}" "${nemo_dir}"
    fi
    if command -v thunar >/dev/null 2>&1; then
        install_thunar_menus "${bin_dir}" "${thunar_uca}"
    fi

    printf '\nHasher installation complete (%s scope).\n' "${SCOPE}"
    printf 'Installed binaries:\n'
    for dst_path in "${installed_binaries[@]}"; do
        printf '  - %s\n' "${dst_path}"
    done
    printf 'PATH: %s\n' "${PATH_STATUS}"
    printf 'Desktop entry: %s\n' "${desktop_path}"
    printf 'Icon: %s\n' "${icon_dst}"
    printf 'File manager context menus:\n'
    if (( ${#REGISTERED_MENUS[@]} == 0 )); then
        printf '  - None (no supported file managers found on PATH: nautilus, dolphin, nemo, thunar)\n'
    else
        local menu_entry
        for menu_entry in "${REGISTERED_MENUS[@]}"; do
            printf '  - %s\n' "${menu_entry}"
        done
    fi

    if (( PATH_NEEDS_RELOAD == 1 )); then
        printf '\nNote: Reload your shell environment to use Hasher from PATH:\n'
        printf '  source "%s/.profile"   # or log out and back in\n' "${target_home}"
    fi
}

main "$@"
