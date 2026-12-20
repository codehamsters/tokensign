# PyInstaller spec: builds TokenSign.app on macOS and TokenSign\TokenSign.exe on Windows/Linux.
# Run from the repository root: pyinstaller packaging/tokensign.spec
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

icon_mac = os.path.join(ROOT, "packaging", "icon.icns")
icon_win = os.path.join(ROOT, "packaging", "icon.ico")

a = Analysis(
    [os.path.join(ROOT, "packaging", "launcher.py")],
    pathex=[ROOT],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "matplotlib", "numpy", "pytest", "playwright"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="TokenSign",
    console=False,
    argv_emulation=sys.platform == "darwin",
    icon=icon_win if sys.platform.startswith("win") and os.path.exists(icon_win) else None,
)
coll = COLLECT(exe, a.binaries, a.datas, name="TokenSign")

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="TokenSign.app",
        icon=icon_mac if os.path.exists(icon_mac) else None,
        bundle_identifier="in.codehamsters.tokensign",
        version=__version__,
        info_plist={
            "CFBundleDisplayName": "TokenSign",
            "CFBundleShortVersionString": __version__,
            "LSUIElement": True,  # runs in the background; the window is the browser
            "NSHighResolutionCapable": True,
            "CFBundleDocumentTypes": [{
                "CFBundleTypeName": "PDF document",
                "CFBundleTypeRole": "Viewer",
                "LSHandlerRank": "Alternate",
                "LSItemContentTypes": ["com.adobe.pdf"],
            }],
        },
    )
