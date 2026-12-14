#!/usr/bin/env bats

# Bats integration tests for scripts/install.sh and scripts/uninstall.sh.
# Exercises --help, --check-deps, --user --skip-build end-to-end, --user uninstall,
# and CLI/permission/missing-binary error handling in an isolated $HOME sandbox.

setup() {
    ORIG_PATH="${PATH}"
    REAL_REPO_ROOT="$(cd -- "${BATS_TEST_DIRNAME}/.." && pwd -P)"
    INSTALL_SCRIPT="${REAL_REPO_ROOT}/scripts/install.sh"
    UNINSTALL_SCRIPT="${REAL_REPO_ROOT}/scripts/uninstall.sh"

    if [[ -n "${BATS_TEST_TMPDIR:-}" ]]; then
        TEST_SANDBOX="${BATS_TEST_TMPDIR}"
        CREATED_SANDBOX=0
    else
        TEST_SANDBOX="$(mktemp -d)"
        CREATED_SANDBOX=1
    fi

    export HOME="${TEST_SANDBOX}/home"
    mkdir -p -- "${HOME}"
    unset XDG_DATA_HOME XDG_CONFIG_HOME

    STUB_BIN="${TEST_SANDBOX}/stubs"
    mkdir -p -- "${STUB_BIN}"
}

teardown() {
    export PATH="${ORIG_PATH}"
    if [[ "${CREATED_SANDBOX:-0}" -eq 1 && -d "${TEST_SANDBOX:-}" ]]; then
        rm -rf -- "${TEST_SANDBOX}"
    fi
}

create_sandbox_repo() {
    SANDBOX_REPO="${TEST_SANDBOX}/repo"
    mkdir -p -- "${SANDBOX_REPO}/scripts" "${SANDBOX_REPO}/assets" "${SANDBOX_REPO}/target/release"
    cp -- "${REAL_REPO_ROOT}/scripts/install.sh" "${SANDBOX_REPO}/scripts/install.sh"
    cp -- "${REAL_REPO_ROOT}/scripts/uninstall.sh" "${SANDBOX_REPO}/scripts/uninstall.sh"
    cp -- "${REAL_REPO_ROOT}/scripts/linux-config.json" "${SANDBOX_REPO}/scripts/linux-config.json"
    cp -- "${REAL_REPO_ROOT}/Cargo.toml" "${SANDBOX_REPO}/Cargo.toml"
    cp -- "${REAL_REPO_ROOT}/assets/hasher.svg" "${SANDBOX_REPO}/assets/hasher.svg"
    chmod +x -- "${SANDBOX_REPO}/scripts/install.sh" "${SANDBOX_REPO}/scripts/uninstall.sh"

    SANDBOX_INSTALL="${SANDBOX_REPO}/scripts/install.sh"
    SANDBOX_UNINSTALL="${SANDBOX_REPO}/scripts/uninstall.sh"
}

create_fake_release_binaries() {
    local bin_name bin_path
    for bin_name in hasher hashcheck; do
        bin_path="${SANDBOX_REPO}/target/release/${bin_name}"
        cat > "${bin_path}" <<EOF
#!/usr/bin/env bash
printf '%s %s\n' "${bin_name}" "\$*"
EOF
        chmod +x -- "${bin_path}"
    done
}

create_stub_executable() {
    local dir="$1"
    local name="$2"
    local exit_code="${3:-0}"
    local stdout_text="${4:-}"
    local target="${dir}/${name}"

    cat > "${target}" <<EOF
#!/usr/bin/env bash
if [[ -n "${stdout_text}" ]]; then
    printf '%s\n' "${stdout_text}"
fi
exit ${exit_code}
EOF
    chmod +x -- "${target}"
}

setup_stubbed_file_managers() {
    local fm
    for fm in nautilus dolphin nemo thunar; do
        create_stub_executable "${STUB_BIN}" "${fm}" 0
    done
    export PATH="${STUB_BIN}:${ORIG_PATH}"
}

build_path_without_cargo() {
    local fallback_dir="${TEST_SANDBOX}/no-cargo-bin"
    mkdir -p -- "${fallback_dir}"

    local python3_real dirname_real
    python3_real="$(command -v python3 || true)"
    dirname_real="$(command -v dirname || true)"
    if [[ -n "${python3_real}" ]]; then
        ln -sf -- "${python3_real}" "${fallback_dir}/python3"
    fi
    if [[ -n "${dirname_real}" ]]; then
        ln -sf -- "${dirname_real}" "${fallback_dir}/dirname"
    fi

    local new_path="${STUB_BIN}:${fallback_dir}"
    local entry
    local -a parts=()
    IFS=':' read -r -a parts <<< "${ORIG_PATH}"
    for entry in "${parts[@]}"; do
        [[ -n "${entry}" ]] || continue
        if [[ ! -x "${entry}/cargo" ]]; then
            new_path="${new_path}:${entry}"
        fi
    done
    printf '%s\n' "${new_path}"
}

seed_preexisting_profile() {
    cat > "${HOME}/.profile" <<'EOF'
# Existing user profile settings
export EDITOR=vim
EOF
}

seed_preexisting_thunar_uca() {
    mkdir -p -- "${HOME}/.config/Thunar"
    cat > "${HOME}/.config/Thunar/uca.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<actions>
  <action>
    <icon>utilities-terminal</icon>
    <name>Open Terminal Here</name>
    <submenu></submenu>
    <unique-id>custom-12345</unique-id>
    <command>exo-open --working-directory %f --launch TerminalEmulator</command>
    <description>Example custom action</description>
    <range>*</range>
    <patterns>*</patterns>
    <directories/>
  </action>
</actions>
EOF
}

@test "install.sh --help outputs usage and exits 0" {
    run "${INSTALL_SCRIPT}" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: install.sh [OPTIONS]"* ]]
    [[ "$output" == *"--user"* ]]
    [[ "$output" == *"--system"* ]]
    [[ "$output" == *"--skip-build"* ]]
    [[ "$output" == *"--check-deps"* ]]
}

@test "uninstall.sh --help outputs usage and exits 0" {
    run "${UNINSTALL_SCRIPT}" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: uninstall.sh [OPTIONS]"* ]]
    [[ "$output" == *"--user"* ]]
    [[ "$output" == *"--system"* ]]
}

@test "install.sh --check-deps --skip-build succeeds without cargo and detects stubbed file managers" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    setup_stubbed_file_managers
    local no_cargo_path
    no_cargo_path="$(build_path_without_cargo)"

    PATH="${no_cargo_path}" run "${INSTALL_SCRIPT}" --check-deps --skip-build
    [ "$status" -eq 0 ]
    [[ "$output" == *"Hasher Linux preflight check:"* ]]
    [[ "$output" == *"[OK]   python3:"* ]]
    [[ "$output" == *"[INFO] cargo: not found (ok with --skip-build)"* ]]
    [[ "$output" == *"[OK]   nautilus"* ]]
    [[ "$output" == *"[OK]   dolphin"* ]]
    [[ "$output" == *"[OK]   thunar"* ]]
    [[ "$output" == *"[OK]   nemo"* ]]
}

@test "install.sh --check-deps fails when cargo is missing without --skip-build" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    local no_cargo_path
    no_cargo_path="$(build_path_without_cargo)"

    PATH="${no_cargo_path}" run "${INSTALL_SCRIPT}" --check-deps
    [ "$status" -ne 0 ]
    [[ "$output" == *"[MISS] cargo"* ]]
}

@test "install.sh --user --skip-build installs binaries, desktop entry, icon, and PATH block idempotently" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    create_sandbox_repo
    create_fake_release_binaries
    setup_stubbed_file_managers
    seed_preexisting_profile

    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -eq 0 ]

    local bin_dir="${HOME}/.local/bin"
    local desktop_file="${HOME}/.local/share/applications/hasher.desktop"
    local icon_file="${HOME}/.local/share/icons/hicolor/scalable/apps/hasher.svg"

    [ -x "${bin_dir}/hasher" ]
    [ -x "${bin_dir}/hashcheck" ]
    [ -f "${desktop_file}" ]
    [ -f "${icon_file}" ]
    cmp -s "${SANDBOX_REPO}/assets/hasher.svg" "${icon_file}"

    grep -Fq '[Desktop Entry]' "${desktop_file}"
    grep -Fq 'Name=Hasher' "${desktop_file}"
    grep -Fq "Exec=\"${bin_dir}/hasher\" -- %F" "${desktop_file}"
    grep -Fq 'Icon=hasher' "${desktop_file}"
    grep -Fq 'Categories=Utility;Security;' "${desktop_file}"

    grep -Fq 'export EDITOR=vim' "${HOME}/.profile"
    grep -Fq '# >>> hasher PATH >>>' "${HOME}/.profile"
    grep -Fq "export PATH=\"${bin_dir}:\${PATH}\"" "${HOME}/.profile"
    grep -Fq '# <<< hasher PATH <<<' "${HOME}/.profile"

    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -eq 0 ]
    local marker_count
    marker_count="$(grep -Fc '# >>> hasher PATH >>>' "${HOME}/.profile")"
    [ "${marker_count}" -eq 1 ]
}

@test "install.sh --user --skip-build installs Dolphin, Nemo, Nautilus, and Thunar context menus" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    create_sandbox_repo
    create_fake_release_binaries
    setup_stubbed_file_managers
    seed_preexisting_thunar_uca

    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -eq 0 ]

    local bin_dir="${HOME}/.local/bin"

    local dolphin_file="${HOME}/.local/share/kio/servicemenus/hasher.desktop"
    [ -f "${dolphin_file}" ]
    grep -Fq 'Type=Service' "${dolphin_file}"
    grep -Fq 'Actions=VerifyHashWithHasher;GetHashWithHasher;' "${dolphin_file}"
    grep -Fq '[Desktop Action VerifyHashWithHasher]' "${dolphin_file}"
    grep -Fq "Exec=\"${bin_dir}/hasher\" --verify -- %F" "${dolphin_file}"
    grep -Fq '[Desktop Action GetHashWithHasher]' "${dolphin_file}"
    grep -Fq "Exec=\"${bin_dir}/hasher\" --get-hash -- %F" "${dolphin_file}"

    local nemo_verify="${HOME}/.local/share/nemo/actions/hasher-verify.nemo_action"
    local nemo_get="${HOME}/.local/share/nemo/actions/hasher-get-hash.nemo_action"
    [ -f "${nemo_verify}" ]
    [ -f "${nemo_get}" ]
    grep -Fq '[Nemo Action]' "${nemo_verify}"
    grep -Fq 'Name=Verify Hash with Hasher' "${nemo_verify}"
    grep -Fq "Exec=\"${bin_dir}/hasher\" --verify -- %F" "${nemo_verify}"
    grep -Fq 'Name=Get Hash with Hasher' "${nemo_get}"
    grep -Fq "Exec=\"${bin_dir}/hasher\" --get-hash -- %F" "${nemo_get}"

    local nautilus_ext="${HOME}/.local/share/nautilus-python/extensions/hasher_menu.py"
    if [[ ! -f "${nautilus_ext}" ]]; then
        local nautilus_verify="${HOME}/.local/share/nautilus/scripts/Verify Hash with Hasher"
        local nautilus_get="${HOME}/.local/share/nautilus/scripts/Get Hash with Hasher"
        [ -x "${nautilus_verify}" ]
        [ -x "${nautilus_get}" ]
        grep -Fq 'NAUTILUS_SCRIPT_SELECTED_FILE_PATHS' "${nautilus_verify}"
        grep -Fq -- '--verify' "${nautilus_verify}"
        grep -Fq 'NAUTILUS_SCRIPT_SELECTED_FILE_PATHS' "${nautilus_get}"
        grep -Fq -- '--get-hash' "${nautilus_get}"
    fi

    local uca_file="${HOME}/.config/Thunar/uca.xml"
    [ -f "${uca_file}" ]
    [ -f "${uca_file}.bak" ]
    grep -Fq '<unique-id>custom-12345</unique-id>' "${uca_file}"
    grep -Fq '<name>Open Terminal Here</name>' "${uca_file}"
    grep -Fq '<unique-id>hasher-VerifyHashWithHasher</unique-id>' "${uca_file}"
    grep -Fq "<command>\"${bin_dir}/hasher\" --verify -- %F</command>" "${uca_file}"
    grep -Fq '<unique-id>hasher-GetHashWithHasher</unique-id>' "${uca_file}"
    grep -Fq "<command>\"${bin_dir}/hasher\" --get-hash -- %F</command>" "${uca_file}"

    # Re-run should upsert Thunar actions without duplicating custom or Hasher actions.
    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -eq 0 ]
    [ "$(grep -Fc '<unique-id>custom-12345</unique-id>' "${uca_file}")" -eq 1 ]
    [ "$(grep -Fc '<unique-id>hasher-VerifyHashWithHasher</unique-id>' "${uca_file}")" -eq 1 ]
    [ "$(grep -Fc '<unique-id>hasher-GetHashWithHasher</unique-id>' "${uca_file}")" -eq 1 ]
}

@test "install.sh --user --skip-build writes Dolphin KF5 service menu when kservices5 exists" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    create_sandbox_repo
    create_fake_release_binaries
    create_stub_executable "${STUB_BIN}" "dolphin" 0
    export PATH="${STUB_BIN}:${ORIG_PATH}"

    local kf5_dir="${HOME}/.local/share/kservices5/ServiceMenus"
    mkdir -p -- "${kf5_dir}"

    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -eq 0 ]

    local kf5_file="${kf5_dir}/hasher.desktop"
    [ -f "${kf5_file}" ]
    grep -Fq 'X-KDE-ServiceTypes=KonqPopupMenu/Plugin' "${kf5_file}"
    grep -Fq "Exec=\"${HOME}/.local/bin/hasher\" --verify -- %F" "${kf5_file}"
    grep -Fq "Exec=\"${HOME}/.local/bin/hasher\" --get-hash -- %F" "${kf5_file}"
}

@test "uninstall.sh --user removes installed artifacts while preserving .profile and Thunar custom actions" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    create_sandbox_repo
    create_fake_release_binaries
    setup_stubbed_file_managers
    seed_preexisting_profile
    seed_preexisting_thunar_uca
    mkdir -p -- "${HOME}/.local/share/kservices5/ServiceMenus"

    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -eq 0 ]

    run "${SANDBOX_UNINSTALL}" --user
    [ "$status" -eq 0 ]

    [ ! -e "${HOME}/.local/bin/hasher" ]
    [ ! -e "${HOME}/.local/bin/hashcheck" ]
    [ ! -e "${HOME}/.local/share/applications/hasher.desktop" ]
    [ ! -e "${HOME}/.local/share/icons/hicolor/scalable/apps/hasher.svg" ]
    [ ! -e "${HOME}/.local/share/kio/servicemenus/hasher.desktop" ]
    [ ! -e "${HOME}/.local/share/kservices5/ServiceMenus/hasher.desktop" ]
    [ ! -e "${HOME}/.local/share/nemo/actions/hasher-verify.nemo_action" ]
    [ ! -e "${HOME}/.local/share/nemo/actions/hasher-get-hash.nemo_action" ]
    [ ! -e "${HOME}/.local/share/nautilus-python/extensions/hasher_menu.py" ]
    [ ! -e "${HOME}/.local/share/nautilus/scripts/Verify Hash with Hasher" ]
    [ ! -e "${HOME}/.local/share/nautilus/scripts/Get Hash with Hasher" ]

    [ -f "${HOME}/.profile" ]
    grep -Fq 'export EDITOR=vim' "${HOME}/.profile"
    ! grep -Fq '# >>> hasher PATH >>>' "${HOME}/.profile"
    ! grep -Fq '# <<< hasher PATH <<<' "${HOME}/.profile"

    local uca_file="${HOME}/.config/Thunar/uca.xml"
    [ -f "${uca_file}" ]
    grep -Fq '<unique-id>custom-12345</unique-id>' "${uca_file}"
    grep -Fq '<name>Open Terminal Here</name>' "${uca_file}"
    ! grep -Fq 'hasher-VerifyHashWithHasher' "${uca_file}"
    ! grep -Fq 'hasher-GetHashWithHasher' "${uca_file}"

    # Idempotent re-run on already-uninstalled home.
    run "${SANDBOX_UNINSTALL}" --user
    [ "$status" -eq 0 ]
}

@test "install.sh and uninstall.sh reject unknown flags and conflicting scopes" {
    run "${INSTALL_SCRIPT}" --unknown-flag
    [ "$status" -eq 2 ]
    [[ "$output" == *"Unknown option: --unknown-flag"* ]]

    run "${UNINSTALL_SCRIPT}" --unknown-flag
    [ "$status" -eq 2 ]
    [[ "$output" == *"Unknown option: --unknown-flag"* ]]

    run "${INSTALL_SCRIPT}" --user --system
    [ "$status" -eq 2 ]
    [[ "$output" == *"Cannot combine --user and --system."* ]]

    run "${UNINSTALL_SCRIPT}" --system --user
    [ "$status" -eq 2 ]
    [[ "$output" == *"Cannot combine --user and --system."* ]]
}

@test "install.sh --skip-build fails clearly when release binaries are missing" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi

    create_sandbox_repo
    setup_stubbed_file_managers

    run "${SANDBOX_INSTALL}" --user --skip-build
    [ "$status" -ne 0 ]
    [[ "$output" == *"Release binary not found"* ]]
}

@test "install.sh --system fails clearly without root or writable system directories" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi
    if [[ "${EUID}" -eq 0 ]] || { [[ -w "/usr/local/bin" ]] && [[ -w "/usr/share/applications" ]]; }; then
        skip "Running as root or system directories are writable"
    fi

    run "${INSTALL_SCRIPT}" --system --skip-build
    [ "$status" -ne 0 ]
    [[ "$output" == *"--system requires root privileges"* ]]
}

@test "uninstall.sh --system fails clearly without root or writable system directories" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 is not installed"
    fi
    if [[ "${EUID}" -eq 0 ]] || { [[ -w "/usr/local/bin" ]] && [[ -w "/usr/share/applications" ]]; }; then
        skip "Running as root or system directories are writable"
    fi

    run "${UNINSTALL_SCRIPT}" --system
    [ "$status" -ne 0 ]
    [[ "$output" == *"--system requires root privileges"* ]]
}
