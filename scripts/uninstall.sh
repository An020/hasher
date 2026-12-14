#!/usr/bin/env bash
# Uninstall Hasher binaries, desktop entry, icon, PATH block, and context menus.
# Usage: ./scripts/uninstall.sh [--user | --system] [--help]
# Exit codes: 0 = success, 1 = runtime/permission error, 2 = invalid arguments.

set -Eeuo pipefail
if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
    shopt -s inherit_errexit
fi
IFS=$'\n\t'

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
readonly CONFIG_PATH="${SCRIPT_DIR}/linux-config.json"
readonly PATH_MARKER_START="# >>> hasher PATH >>>"
readonly PATH_MARKER_END="# <<< hasher PATH <<<"

SCOPE=""

on_error() {
    local line="$1"
    local code="$2"
    printf '[ERROR] %s failed at line %s (exit %s)\n' "${SCRIPT_NAME}" "${line}" "${code}" >&2
}

trap 'on_error "${LINENO}" "$?"' ERR

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_error() {
    printf '[ERROR] %s\n' "$*" >&2
}

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Uninstall Hasher binaries, desktop entry, icon, PATH block, and file-manager
context menus driven by scripts/linux-config.json.

Options:
  --user       Uninstall from current user directories (~/.local) [default]
  --system     Uninstall system-wide (/usr/local/bin, /usr/share); requires root/sudo
  -h, --help   Show this help message and exit

Examples:
  ./scripts/${SCRIPT_NAME}
  sudo ./scripts/${SCRIPT_NAME} --system

Exit codes:
  0  Success
  1  Missing python3/config or permission/uninstall error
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

resolve_target_user_home() {
    local user_name="$1"
    python3 - "$user_name" <<'PY'
import pwd, sys
entry = pwd.getpwnam(sys.argv[1])
print(f"{entry.pw_dir}\t{entry.pw_uid}\t{entry.pw_gid}")
PY
}

remove_file_if_exists() {
    local target="$1"
    if [[ -f "${target}" || -L "${target}" ]]; then
        rm -f -- "${target}"
        printf 'Removed: %s\n' "${target}"
    else
        printf 'Not present: %s\n' "${target}"
    fi
}

remove_profile_path_block() {
    local profile_file="$1"
    if [[ ! -f "${profile_file}" ]]; then
        printf 'Not present: %s\n' "${profile_file}"
        return 0
    fi

    python3 - "${profile_file}" "${PATH_MARKER_START}" "${PATH_MARKER_END}" <<'PY'
import os
import sys
import tempfile

profile_path, start_marker, end_marker = sys.argv[1], sys.argv[2], sys.argv[3]
with open(profile_path, "r", encoding="utf-8") as fh:
    lines = fh.readlines()

new_lines = []
inside = False
removed = False
for line in lines:
    stripped = line.rstrip("\r\n")
    if stripped == start_marker:
        inside = True
        removed = True
        # Drop one preceding blank separator line if present.
        if new_lines and new_lines[-1] in ("\n", "\r\n"):
            new_lines.pop()
        continue
    if inside:
        if stripped == end_marker:
            inside = False
        continue
    new_lines.append(line)

if not removed:
    print(f"Not present: PATH block in {profile_path}")
    raise SystemExit(0)

profile_dir = os.path.dirname(profile_path) or "."
st = os.stat(profile_path)
fd, tmp_path = tempfile.mkstemp(prefix=".profile-", dir=profile_dir)
try:
    os.close(fd)
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.writelines(new_lines)
    os.chmod(tmp_path, st.st_mode & 0o777)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(tmp_path, st.st_uid, st.st_gid)
    os.replace(tmp_path, profile_path)
except Exception:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
    raise

print(f"Removed: PATH block in {profile_path}")
PY
}

remove_thunar_actions() {
    local uca_path="$1"
    if [[ -z "${uca_path}" || ! -f "${uca_path}" ]]; then
        printf 'Not present: %s\n' "${uca_path:-Thunar uca.xml (skipped)}"
        return 0
    fi

    python3 - "${CONFIG_PATH}" "${uca_path}" "${TARGET_UID:-}" "${TARGET_GID:-}" <<'PY'
import json
import os
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET

cfg_path, uca_path, uid_raw, gid_raw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(cfg_path, "r", encoding="utf-8") as fh:
    verbs = json.load(fh)["contextMenuVerbs"]

managed_ids = {f"hasher-{v['keyName'].strip()}" for v in verbs}

try:
    tree = ET.parse(uca_path)
except ET.ParseError as exc:
    raise SystemExit(f"Failed to parse Thunar config {uca_path}: {exc}")

root = tree.getroot()
if root.tag != "actions":
    raise SystemExit(f"Unexpected root tag <{root.tag}> in {uca_path}; expected <actions>")

to_remove = []
for action_el in list(root.findall("action")):
    uid_el = action_el.find("unique-id")
    uid_val = uid_el.text.strip() if (uid_el is not None and uid_el.text) else ""
    if uid_val in managed_ids:
        to_remove.append(action_el)

if not to_remove:
    print(f"Not present: Hasher actions in {uca_path}")
    raise SystemExit(0)

bak_path = f"{uca_path}.bak"
if os.path.islink(bak_path):
    os.unlink(bak_path)
shutil.copy2(uca_path, bak_path)
if uid_raw and gid_raw and hasattr(os, "geteuid") and os.geteuid() == 0:
    os.chown(bak_path, int(uid_raw), int(gid_raw))
for action_el in to_remove:
    root.remove(action_el)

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
    if uid_raw and gid_raw and hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(tmp_path, int(uid_raw), int(gid_raw))
    os.replace(tmp_path, uca_path)
except Exception:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
    raise

print(f"Removed {len(to_remove)} Hasher action(s) from {uca_path} (backup: {uca_path}.bak)")
PY
}

main() {
    parse_args "$@"

    if [[ ! -f "${CONFIG_PATH}" ]]; then
        log_error "Configuration file not found: ${CONFIG_PATH}"
        exit 1
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        log_error "python3 is required to read ${CONFIG_PATH} during uninstall."
        exit 1
    fi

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

    local -a binaries=()
    local app_id="" icon_name=""
    local -a verb_labels=()
    local -a verb_slugs=()

    eval_meta="$(python3 - "${CONFIG_PATH}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
print("APP_ID\t" + cfg["desktopEntry"]["appId"].strip())
print("ICON_NAME\t" + cfg["desktopEntry"]["iconName"].strip())
for b in cfg["binaries"]:
    print("BIN\t" + b.strip())
for v in cfg["contextMenuVerbs"]:
    print("LABEL\t" + v["label"].strip())
    print("SLUG\t" + v["slug"].strip())
PY
)"
    local kind val
    while IFS=$'\t' read -r kind val; do
        case "${kind}" in
            APP_ID) app_id="${val}" ;;
            ICON_NAME) icon_name="${val}" ;;
            BIN) binaries+=("${val}") ;;
            LABEL) verb_labels+=("${val}") ;;
            SLUG) verb_slugs+=("${val}") ;;
        esac
    done <<< "${eval_meta}"

    printf '\nHasher uninstall (%s scope):\n' "${SCOPE}"

    local b
    for b in "${binaries[@]}"; do
        remove_file_if_exists "${bin_dir}/${b}"
    done

    remove_file_if_exists "${apps_dir}/${app_id}.desktop"
    remove_file_if_exists "${icons_dir}/${icon_name}.svg"

    if [[ "${SCOPE}" == "user" ]]; then
        remove_profile_path_block "${target_home}/.profile"
    fi

    remove_file_if_exists "${nautilus_ext_dir}/hasher_menu.py"
    if [[ -n "${nautilus_scripts_dir}" ]]; then
        local lbl
        for lbl in "${verb_labels[@]}"; do
            remove_file_if_exists "${nautilus_scripts_dir}/${lbl}"
        done
    elif [[ "${SCOPE}" == "system" ]]; then
        log_warn "No SUDO_USER set; skipped per-user Nautilus scripts cleanup."
    fi

    remove_file_if_exists "${kio_dir}/${app_id}.desktop"
    if [[ -d "${kservices5_dir}" || -f "${kservices5_dir}/${app_id}.desktop" ]]; then
        remove_file_if_exists "${kservices5_dir}/${app_id}.desktop"
    fi

    local slug
    for slug in "${verb_slugs[@]}"; do
        remove_file_if_exists "${nemo_dir}/${slug}.nemo_action"
    done

    if [[ -n "${thunar_uca}" ]]; then
        remove_thunar_actions "${thunar_uca}"
    elif [[ "${SCOPE}" == "system" ]]; then
        log_warn "No SUDO_USER set; skipped per-user Thunar uca.xml cleanup."
    fi

    if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "${apps_dir}" ]]; then
        update-desktop-database -- "${apps_dir}" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        local hicolor_dir="${icons_dir}/../.."
        if [[ -d "${hicolor_dir}" ]]; then
            gtk-update-icon-cache -f -t -- "${hicolor_dir}" >/dev/null 2>&1 || true
        fi
    fi

    printf '\nHasher uninstall complete.\n'
}

main "$@"
