#!/usr/bin/env bash
# Authentix installer for Linux.
#   ./install.sh              set up .venv, install packages, add the menu and desktop icon
#   ./install.sh --uninstall  remove the menu and desktop icon (your files stay)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$APP_DIR/.venv"
ICON="$APP_DIR/assets/icons/authentix.png"
MAIN="$APP_DIR/frontend/main.py"
MENU_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
MENU_FILE="$MENU_DIR/authentix.desktop"
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
DESKTOP_FILE="$DESKTOP_DIR/authentix.desktop"

say()  { printf "\033[1;36m==>\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33mWarning:\033[0m %s\n" "$*"; }
die()  { printf "\033[1;31mError:\033[0m %s\n" "$*" >&2; exit 1; }

if [[ "${1:-}" == "--uninstall" ]]; then
    rm -f "$MENU_FILE" "$DESKTOP_FILE"
    command -v update-desktop-database >/dev/null && update-desktop-database "$MENU_DIR" || true
    say "Removed the Authentix menu entry and desktop icon."
    exit 0
fi

# 1. Python 3.11 or newer
PYTHON="${PYTHON:-python3}"
command -v "$PYTHON" >/dev/null || die "python3 was not found. Install Python 3.11 or newer first."
"$PYTHON" -c "import sys; sys.exit(sys.version_info < (3, 11))" \
    || die "Authentix needs Python 3.11 or newer (found $("$PYTHON" --version 2>&1))."

# 2. zbar (system library used to read QR codes)
if ! ldconfig -p 2>/dev/null | grep libzbar >/dev/null; then
    warn "The zbar library is missing, so QR scanning will not work. Install it with:"
    echo "    Arch/CachyOS:  sudo pacman -S zbar"
    echo "    Debian/Ubuntu: sudo apt install libzbar0"
    echo "    Fedora:        sudo dnf install zbar"
fi

# 3. Virtual environment and packages
if [[ ! -x "$VENV/bin/python" ]]; then
    say "Creating the virtual environment in .venv"
    "$PYTHON" -m venv "$VENV"
fi
say "Installing Python packages (this can take a few minutes the first time)"
"$VENV/bin/python" -m pip install --upgrade pip >/dev/null
"$VENV/bin/python" -m pip install -r "$APP_DIR/requirements.txt"

# 4. API key file (never committed: .env is in .gitignore)
if [[ ! -f "$APP_DIR/.env" ]]; then
    cp "$APP_DIR/.env.example" "$APP_DIR/.env"
    chmod 600 "$APP_DIR/.env"
    say "Created .env. Add your Google Safe Browsing key there if you have one (optional)."
fi

# 5. Menu entry and desktop icon
chmod +x "$MAIN"
mkdir -p "$MENU_DIR"
cat > "$MENU_FILE" <<DESKTOP
[Desktop Entry]
Type=Application
Version=1.0
Name=Authentix
GenericName=Scam Risk Checker
Comment=Verify Before You Trust: check URLs, messages, call scripts, QR codes and screenshots
Exec="$VENV/bin/python" "$MAIN"
Path=$APP_DIR
Icon=$ICON
Terminal=false
Categories=Utility;Security;
Keywords=scam;phishing;url;qr;security;
StartupWMClass=authentix
StartupNotify=true
DESKTOP
chmod +x "$MENU_FILE"
command -v update-desktop-database >/dev/null && update-desktop-database "$MENU_DIR" || true

if [[ -d "$DESKTOP_DIR" ]]; then
    cp "$MENU_FILE" "$DESKTOP_FILE"
    chmod +x "$DESKTOP_FILE"
    # GNOME and some other desktops only launch icons marked as trusted.
    command -v gio >/dev/null && gio set "$DESKTOP_FILE" metadata::trusted true 2>/dev/null || true
    say "Added the Authentix icon to $DESKTOP_DIR"
fi

say "Done. Start Authentix from the app menu, the desktop icon, or:"
echo "    $VENV/bin/python $MAIN"
