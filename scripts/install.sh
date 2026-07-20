#!/usr/bin/env bash
# langhost system installer for Kali Linux / Raspberry Pi (arm64/armv7/x86_64)
#
# Tolerant by design: a broken third-party apt source (e.g. cloudflared,
# microsoft, docker) must NOT block langhost installation. We disable
# `set -e` for apt operations and verify each dependency at the end.
set -uo pipefail

OK=()
MISSING=()

info()  { printf '\033[36m[*]\033[0m %s\n' "$*"; }
good()  { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn()  { printf '\033[33m[!]\033[0m %s\n' "$*"; }
err()   { printf '\033[31m[x]\033[0m %s\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
    err "Run with sudo: sudo scripts/install.sh"
    exit 1
fi

# ---------------------------------------------------------------------------
# Detect broken third-party apt sources that make `apt-get update` fail.
# We do NOT remove them; we just report and continue with whatever works.
# ---------------------------------------------------------------------------
info "Scanning apt sources for broken third-party repositories..."
BROKEN_SOURCES=()
for src in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [[ -f "$src" ]] || continue
    if grep -qiE 'cloudflared|cloudflare|packages\.microsoft|download\.docker|packages\.google' "$src" 2>/dev/null; then
        BROKEN_SOURCES+=("$src")
    fi
done
if (( ${#BROKEN_SOURCES[@]} > 0 )); then
    warn "Found potentially incompatible third-party apt sources (known to 404 on Kali):"
    for s in "${BROKEN_SOURCES[@]}"; do
        warn "  - $s"
    done
    warn "These may break 'apt-get update'. Continuing with available repos only."
fi

# ---------------------------------------------------------------------------
# apt-get update — tolerate partial failures so a single broken 404 repo
# does not block the whole install.
# ---------------------------------------------------------------------------
info "Running apt-get update (tolerant — will continue if some repos 404)..."
if ! apt-get update -o Acquire::AllowInsecureRepositories=true 2>&1 | tee /tmp/langhost-apt-update.log; then
    warn "apt-get update reported errors (likely from third-party repos above)."
    warn "Kali's own repos should still be usable. Proceeding..."
fi

# ---------------------------------------------------------------------------
# Install system packages. We retry once with --fix-missing in case some
# index entries were skipped due to the 404 repos.
# ---------------------------------------------------------------------------
info "Installing system dependencies (nmap, libpcap-dev, avahi, python, curl, unzip)..."
PKGS=(nmap libpcap-dev avahi-utils python3-pip python3-venv curl unzip)
if apt-get install -y -qq "${PKGS[@]}" 2>/dev/null; then
    good "apt-get install succeeded"
elif apt-get install -y -qq --fix-missing "${PKGS[@]}" 2>/dev/null; then
    good "apt-get install succeeded (with --fix-missing)"
else
    err "apt-get install failed. Common fixes:"
    err "  1. Disable broken third-party sources listed above, e.g.:"
    err "       sudo mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.disabled"
    err "  2. Re-run: sudo apt-get update && sudo apt-get install ${PKGS[*]}"
    err "  3. Then re-run this script."
    exit 2
fi

# ---------------------------------------------------------------------------
# rustscan — download prebuilt binary matching the CPU arch
# ---------------------------------------------------------------------------
ARCH=$(uname -m)
info "Detected arch: $ARCH"

RUSTSCAN_URL=""
case "$ARCH" in
    aarch64|arm64)  RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/latest/download/rustscan-aarch64-linux.zip" ;;
    armv7l|armhf)   RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/latest/download/rustscan-armv7-linux.zip" ;;
    x86_64)         RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/latest/download/rustscan-x86_64-linux.zip" ;;
    *)
        warn "Unsupported arch for rustscan auto-install: $ARCH (nmap fallback will be used)"
        ;;
esac

if command -v rustscan >/dev/null 2>&1; then
    good "rustscan already installed: $(command -v rustscan)"
elif [[ -n "$RUSTSCAN_URL" ]]; then
    info "Installing rustscan from $RUSTSCAN_URL"
    TMP=$(mktemp -d)
    if curl -fsSL "$RUSTSCAN_URL" -o "$TMP/rustscan.zip" && unzip -o -q "$TMP/rustscan.zip" -d "$TMP"; then
        BINARY=$(find "$TMP" -type f -name 'rustscan*' -executable | head -1)
        [[ -z "$BINARY" ]] && BINARY="$TMP/rustscan"
        install -m 0755 "$BINARY" /usr/local/bin/rustscan && \
            good "rustscan installed at /usr/local/bin/rustscan"
    else
        warn "rustscan download failed — langhost will use the python-nmap fallback (slower but fine)."
    fi
    rm -rf "$TMP"
fi

# ---------------------------------------------------------------------------
# pipx — bootstrap Python package installer
# ---------------------------------------------------------------------------
if command -v pipx >/dev/null 2>&1; then
    good "pipx already installed: $(command -v pipx)"
else
    info "Installing pipx"
    if apt-get install -y -qq pipx 2>/dev/null; then
        good "pipx installed via apt"
    elif python3 -m pip install --user --quiet pipx 2>/dev/null; then
        good "pipx installed via pip"
        export PATH="$HOME/.local/bin:$PATH"
    else
        warn "pipx install failed — you can install langhost with 'pip install .' instead."
    fi
    if command -v pipx >/dev/null 2>&1; then
        pipx ensurepath >/dev/null 2>&1 || true
    fi
fi

# ---------------------------------------------------------------------------
# Final verification + clear summary so the user knows exactly what's ready.
# ---------------------------------------------------------------------------
check_tool() {
    local name="$1"
    if command -v "$name" >/dev/null 2>&1; then
        OK+=("$name ($(command -v "$name"))")
    else
        MISSING+=("$name")
    fi
}
check_lib() {
    if dpkg -s "$1" >/dev/null 2>&1; then
        OK+=("lib: $1")
    else
        MISSING+=("lib: $1")
    fi
}

check_tool nmap
check_tool rustscan
check_tool curl
check_tool unzip
check_tool python3
check_tool pipx
check_lib libpcap-dev

echo
info "==================== langhost install summary ===================="
if (( ${#OK[@]} > 0 )); then
    for s in "${OK[@]}"; do good "  $s"; done
fi
if (( ${#MISSING[@]} > 0 )); then
    for s in "${MISSING[@]}"; do warn "  missing: $s"; done
fi
echo "=================================================================="

if command -v pipx >/dev/null 2>&1; then
    echo
    info "Next steps — install the langhost CLI:"
    if [[ -f "$(pwd)/pyproject.toml" ]]; then
        echo "    pipx install --force '$(pwd)'"
    else
        echo "    pipx install git+https://github.com/berodcdev/langhost.git"
    fi
    echo
    info "Making langhost available to sudo (symlink to /usr/local/bin)..."
    # pipx installs to ~/.local/bin which sudo's secure_path doesn't include.
    # We resolve the actual binary target and symlink it system-wide so
    # `sudo langhost` works out of the box.
    LANGHOST_BIN=$(command -v langhost 2>/dev/null || true)
    if [[ -z "$LANGHOST_BIN" ]]; then
        # Try the pipx default location directly
        LANGHOST_BIN="$HOME/.local/bin/langhost"
    fi
    if [[ -f "$LANGHOST_BIN" ]]; then
        ln -sf "$LANGHOST_BIN" /usr/local/bin/langhost
        good "symlinked $LANGHOST_BIN -> /usr/local/bin/langhost"
        good "you can now run: sudo langhost"
    else
        warn "langhost binary not found at $LANGHOST_BIN"
        warn "After 'pipx install .', run:"
        echo "    sudo ln -sf \"\$HOME/.local/bin/langhost\" /usr/local/bin/langhost"
        echo "    sudo langhost"
    fi
    echo
    info "Run the scan:"
    echo "    sudo langhost          # full recon (needs root for ARP)"
    echo "    langhost --demo        # synthetic demo (no root, no network)"
else
    echo
    warn "pipx is not available. Install langhost with pip instead:"
    echo "    sudo python3 -m pip install ."
    echo "    sudo langhost"
fi

if [[ -f /tmp/langhost-apt-update.log ]]; then
    echo
    warn "apt-get update log saved to /tmp/langhost-apt-update.log"
    warn "If the broken third-party repos keep causing trouble, disable them with:"
    echo "    sudo mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.disabled"
    echo "    sudo apt-get update"
fi
