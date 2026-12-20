#!/bin/bash
# DSCSign installer for macOS (and Linux).
#   ./install.sh          normal install
#   ./install.sh --intel  Apple Silicon Mac whose token driver is Intel-only (runs under Rosetta)
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.dscsign"
ARCH=""
[ "$1" = "--intel" ] && ARCH="arch -x86_64"

PY="$(command -v python3 || true)"
if [ -z "$PY" ] || ! $ARCH "$PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
  echo "DSCSign needs Python 3.10 or newer."
  echo "Install it from https://www.python.org/downloads/ (the macOS installer), then run this again."
  [ "$(uname)" = "Darwin" ] && open "https://www.python.org/downloads/"
  exit 1
fi
echo "Using $($ARCH "$PY" --version)"
rm -rf "$DEST/venv"
mkdir -p "$DEST"
$ARCH "$PY" -m venv "$DEST/venv"
$ARCH "$DEST/venv/bin/python" -m pip install -q --upgrade pip
$ARCH "$DEST/venv/bin/python" -m pip install -q "$HERE"
BIN="$DEST/venv/bin/dscsign"

if [ "$(uname)" = "Darwin" ]; then
  APP="$HOME/Applications/DSCSign.app"
  mkdir -p "$HOME/Applications"
  rm -rf "$APP"
  CMD="$ARCH '$BIN'"
  osacompile -o "$APP" \
    -e 'on run' \
    -e "  do shell script \"nohup $CMD web > '$DEST/log.txt' 2>&1 &\"" \
    -e 'end run' \
    -e 'on open theFiles' \
    -e '  repeat with f in theFiles' \
    -e "    do shell script \"nohup $CMD web \" & quoted form of POSIX path of f & \" > '$DEST/log.txt' 2>&1 &\"" \
    -e '  end repeat' \
    -e 'end open'
  # Offer DSCSign in Finder's "Open With" menu for PDFs.
  PL="$APP/Contents/Info.plist"
  /usr/libexec/PlistBuddy -c "Delete :CFBundleDocumentTypes" "$PL" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Add :CFBundleDocumentTypes array" \
    -c "Add :CFBundleDocumentTypes:0 dict" \
    -c "Add :CFBundleDocumentTypes:0:CFBundleTypeName string PDF document" \
    -c "Add :CFBundleDocumentTypes:0:CFBundleTypeRole string Viewer" \
    -c "Add :CFBundleDocumentTypes:0:LSHandlerRank string Alternate" \
    -c "Add :CFBundleDocumentTypes:0:LSItemContentTypes array" \
    -c "Add :CFBundleDocumentTypes:0:LSItemContentTypes:0 string com.adobe.pdf" "$PL"
  /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier in.codehamsters.dscsign.launcher" "$PL" 2>/dev/null || \
    /usr/libexec/PlistBuddy -c "Add :CFBundleIdentifier string in.codehamsters.dscsign.launcher" "$PL"
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP" 2>/dev/null || true
  echo
  echo "Installed DSCSign in ~/Applications."
  echo "Open it from Launchpad or Spotlight, drag a PDF onto its icon, or right-click a PDF > Open With > DSCSign."
  echo "The first time, macOS may ask you to allow it: click Open."
else
  echo
  echo "Installed. Run:  $BIN"
fi
echo
echo "Token drivers found on this computer:"
$ARCH "$BIN" libs || true
