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
# Detect the REAL user (the one who ran sudo), not root.
# This is critical: pipx installs to the user's ~/.local, and we need to
# symlink the CORRECT path so `sudo langhost` finds it.
# ---------------------------------------------------------------------------
REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME=$(getent passwd "$REAL_USER" | cut -d: -f6)
if [[ -z "$REAL_HOME" || "$REAL_HOME" == "/root" ]]; then
    # Fallback: try common locations
    for h in /home/*; do
        if [[ -d "$h/.local/bin" ]]; then
            REAL_HOME="$h"
            REAL_USER=$(basename "$h")
            break
        fi
    done
fi
info "Running as root, real user: $REAL_USER (home: $REAL_HOME)"

# ---------------------------------------------------------------------------
# Detect broken third-party apt sources that make `apt-get update` fail.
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
# Install system packages.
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
    else
        warn "pipx install failed — will try pip install . as fallback."
    fi
fi

# ---------------------------------------------------------------------------
# Install langhost itself (pipx preferred, pip fallback)
# We install as the REAL USER so the venv lives in the right home directory.
# ---------------------------------------------------------------------------
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
info "Project directory: $PROJECT_DIR"

LANGHOST_INSTALLED=false

if command -v pipx >/dev/null 2>&1; then
    info "Installing langhost via pipx (as user $REAL_USER)..."
    # Run pipx as the real user so the venv goes to THEIR home, not /root
    if su - "$REAL_USER" -c "pipx install --force '$PROJECT_DIR'" 2>&1; then
        good "langhost installed via pipx for user $REAL_USER"
        LANGHOST_INSTALLED=true
    else
        warn "pipx install failed, trying pip fallback..."
    fi
fi

if [[ "$LANGHOST_INSTALLED" == "false" ]]; then
    info "Installing langhost via pip (system-wide)..."
    if pip install --break-system-packages "$PROJECT_DIR" 2>&1; then
        good "langhost installed system-wide via pip"
        LANGHOST_INSTALLED=true
    else
        # Older pip without --break-system-packages
        if pip install "$PROJECT_DIR" 2>&1; then
            good "langhost installed system-wide via pip"
            LANGHOST_INSTALLED=true
        else
            err "Failed to install langhost. Try manually:"
            err "  pipx install .   (as your user, not sudo)"
            err "  sudo ln -sf \$HOME/.local/bin/langhost /usr/local/bin/langhost"
        fi
    fi
fi

# ---------------------------------------------------------------------------
# Create sudo-friendly symlink so `sudo langhost` always works.
# pipx puts the binary in REAL_HOME/.local/bin which sudo's secure_path
# does NOT include. We symlink it to /usr/local/bin which IS on secure_path.
# ---------------------------------------------------------------------------
info "Ensuring 'sudo langhost' works..."
LANGHOST_BIN=""

# Try multiple locations to find the actual binary
for candidate in \
    "$REAL_HOME/.local/bin/langhost" \
    "/usr/local/bin/langhost" \
    "/usr/bin/langhost"; do
    if [[ -f "$candidate" ]]; then
        LANGHOST_BIN="$candidate"
        break
    fi
done

if [[ -n "$LANGHOST_BIN" ]]; then
    # Create symlink only if the binary isn't already in /usr/local/bin
    if [[ "$LANGHOST_BIN" != "/usr/local/bin/langhost" ]]; then
        ln -sf "$LANGHOST_BIN" /usr/local/bin/langhost
        good "symlinked: $LANGHOST_BIN -> /usr/local/bin/langhost"
    else
        good "langhost already at /usr/local/bin/langhost"
    fi
    # Verify it actually runs
    if /usr/local/bin/langhost --version >/dev/null 2>&1; then
        good "VERIFIED: /usr/local/bin/langhost runs correctly!"
        good "You can now run:  sudo langhost"
    else
        warn "Binary found at $LANGHOST_BIN but it failed to execute."
        warn "This might be a Python path issue. Try running directly:"
        echo "    $LANGHOST_BIN --version"
    fi
else
    warn "langhost binary not found. Check if the install above succeeded."
    warn "Manual fix if pipx was used:"
    echo "    sudo ln -sf $REAL_HOME/.local/bin/langhost /usr/local/bin/langhost"
fi

# ---------------------------------------------------------------------------
# Final verification + clear summary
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

# Check langhost specifically
if /usr/local/bin/langhost --version >/dev/null 2>&1; then
    OK+=("langhost ($(/usr/local/bin/langhost --version 2>&1))")
elif [[ -n "$LANGHOST_BIN" ]] && "$LANGHOST_BIN" --version >/dev/null 2>&1; then
    OK+=("langhost ($LANGHOST_BIN)")
else
    MISSING+=("langhost")
fi

echo
info "==================== langhost install summary ===================="
if (( ${#OK[@]} > 0 )); then
    for s in "${OK[@]}"; do good "  $s"; done
fi
if (( ${#MISSING[@]} > 0 )); then
    for s in "${MISSING[@]}"; do warn "  missing: $s"; done
fi
echo "=================================================================="

if /usr/local/bin/langhost --version >/dev/null 2>&1; then
    echo
    good "Everything ready! Run:"
    echo "    sudo langhost          # full recon (needs root for ARP)"
    echo "    langhost --demo        # synthetic demo (no root, no network)"
else
    echo
    warn "langhost isn't ready yet. If pipx was used, try:"
    echo "    sudo ln -sf $REAL_HOME/.local/bin/langhost /usr/local/bin/langhost"
    echo "    sudo langhost"
fi

if [[ -f /tmp/langhost-apt-update.log ]]; then
    echo
    warn "apt-get update log: /tmp/langhost-apt-update.log"
    warn "To disable the broken cloudflared repo:"
    echo "    sudo mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.disabled"
    echo "    sudo apt-get update"
fi
