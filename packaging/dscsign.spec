# PyInstaller spec: builds DSCSign.app on macOS and DSCSign\DSCSign.exe on Windows/Linux.
# Run from the repository root: pyinstaller packaging/dscsign.spec
import os
import sys
from PyInstaller.utils.hooks import collect_all, collect_data_files

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
sys.path.insert(0, ROOT)
from tokensign import __version__  # noqa: E402

datas = [(os.path.join(ROOT, "tokensign", "static"), "tokensign/static")]
binaries, hiddenimports = [], ["pkcs11", "pkcs11._pkcs11", "tokensign.oscert", "tokensign.web"]
for pkg in ("pyhanko", "pyhanko_certvalidator", "pypdfium2", "pypdfium2_raw"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h
datas += collect_data_files("reportlab")

# In-app window (pywebview): WebKit on macOS, Edge WebView2 on Windows. Linux uses the browser.
if sys.platform == "darwin" or sys.platform.startswith("win"):
    d, b, h = collect_all("webview")
    datas += d
    binaries += b
    hiddenimports += [m for m in h if not any(x in m for x in (".qt", ".gtk", ".cef", ".android"))]
    hiddenimports += ["webview.platforms.cocoa"] if sys.platform == "darwin" else \
        ["webview.platforms.winforms", "webview.platforms.edgechromium", "clr"]
    if sys.platform.startswith("win"):
        for pkg in ("pythonnet", "clr_loader"):
            d, b, h = collect_all(pkg)
            datas += d
            binaries += b
            hiddenimports += h

icon_mac = os.path.join(ROOT, "packaging", "icon.icns")
icon_win = os.path.join(ROOT, "packaging", "icon.ico")

a = Analysis(
    [os.path.join(ROOT, "packaging", "launcher.py")],
    pathex=[ROOT],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "matplotlib", "numpy", "pytest", "playwright", "PyQt5", "PyQt6",
              "PySide2", "PySide6", "qtpy", "gi", "cefpython3"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="DSCSign",
    console=False,
    argv_emulation=sys.platform == "darwin",
    icon=icon_win if sys.platform.startswith("win") and os.path.exists(icon_win) else None,
)
coll = COLLECT(exe, a.binaries, a.datas, name="DSCSign")

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="DSCSign.app",
        icon=icon_mac if os.path.exists(icon_mac) else None,
        bundle_identifier="in.codehamsters.dscsign",
        version=__version__,
        info_plist={
            "CFBundleDisplayName": "DSCSign",
            "CFBundleShortVersionString": __version__,
            "LSUIElement": False,  # a normal app: Dock icon, menu bar, its own window
            "NSHighResolutionCapable": True,
            "CFBundleDocumentTypes": [{
                "CFBundleTypeName": "PDF document",
                "CFBundleTypeRole": "Viewer",
                "LSHandlerRank": "Alternate",
                "LSItemContentTypes": ["com.adobe.pdf"],
            }],
        },
    )
