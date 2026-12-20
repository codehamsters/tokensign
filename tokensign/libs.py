"""Find the PKCS#11 drivers that token software installs, and name the token brand.

Every USB token vendor ships a PKCS#11 library with its driver. We look for the
known ones, then scan the usual folders for anything that looks like one. Each
library that loads is asked which tokens are plugged in, so whatever token you
have, the driver that can talk to it is picked automatically.
"""
import glob
import os
import re
import sys

# (brand, vendor, file names that vendor installs). File names are matched
# case-insensitively anywhere in the search folders.
BRANDS = [
    ("HyperPKI HYP2003", "Hypersecu", ["eps2003csp11v2.dll", "libcastle_v2.1.0.0.dylib", "libcastle_v2.so.1.0.0",
                                      "libcastle_v2.dylib", "hypersecu_p11.dll", "libhypersecu_p11.dylib"]),
    ("ePass2003", "Feitian", ["eps2003csp11.dll", "libcastle.1.0.0.dylib", "libcastle.so.1.0.0",
                              "libeps2003csp11.so", "libeps2003csp11.dylib", "libcastle.dylib", "ngp11v211.dll"]),
    ("ProxKey", "Watchdata", ["signaturep11.dll", "libwdpkcs_proxkey.dylib", "libwdpkcs_signaturep11.dylib",
                              "libwdpkcs_signaturep11.so", "libwdpkcs_proxkey.so"]),
    ("Watchdata token", "Watchdata", ["wdpkcs.dll", "libwdpkcs.dylib", "libwdpkcs.so", "wdpkcs_icbc.dll"]),
    ("mToken CryptoID", "Longmai", ["cryptoida_pkcs11.dll", "cryptoid_pkcs11.dll", "mtoken_pkcs11.dll",
                                    "mtoken_gmp11.dll", "libcryptoida_pkcs11.dylib", "libcryptoid_pkcs11.dylib",
                                    "libcryptoida_pkcs11.so", "libcryptoid_pkcs11.so", "libmtoken_gmp11.dylib",
                                    "libmtoken_pkcs11.dylib", "libmtoken_pkcs11.so"]),
    ("Trust Key", "Trust Key", ["trustkeyp11_nd_v34.dll", "trustkeyp11.dll", "libtrustkeyp11.dylib",
                                "libtrustkey_p11.dylib", "libtrustkeyp11.so"]),
    ("SafeNet eToken", "Thales (SafeNet)", ["etpkcs11.dll", "libetpkcs11.dylib", "libetpkcs11.so",
                                            "libetoken.dylib", "libetoken.so"]),
    ("Gemalto IDPrime", "Thales (Gemalto)", ["idprimepkcs11.dll", "idprimepkcs1164.dll", "libidprimepkcs11.dylib",
                                             "libidprimepkcs11.so", "gclib.dll", "libgclib.dylib"]),
    ("Bit4id", "Bit4id", ["bit4xpki.dll", "bit4ipki.dll", "bit4opki.dll", "libbit4xpki.dylib",
                          "libbit4ipki.dylib", "libbit4xpki.so", "libbit4ipki.so"]),
    ("Precision Innait", "Precision Biometric", ["innait_pkcs11.dll", "innaitpkcs11.dll", "libinnait_pkcs11.dylib",
                                                 "libinnaitpkcs11.dylib", "libinnait_pkcs11.so"]),
    ("StarKey", "Giesecke+Devrient", ["aetpkss1.dll", "libaetpkss.dylib", "libaetpkss.so"]),
    ("Athena / ASEKey", "Athena", ["asepkcs.dll", "libasepkcs.dylib", "libasepkcs.so"]),
    ("Aladdin eToken (legacy)", "Aladdin", ["etpkcs11.dll"]),
    ("YubiKey (PIV)", "Yubico", ["libykcs11.dll", "libykcs11.dylib", "libykcs11.so"]),
    ("OpenSC (generic smart cards)", "OpenSC", ["opensc-pkcs11.dll", "opensc-pkcs11.so", "opensc-pkcs11.dylib"]),
    ("SoftHSM (test token)", "SoftHSM", ["softhsm2.dll", "libsofthsm2.so", "libsofthsm2.dylib"]),
]

# Brand from what the token itself reports (manufacturer / model / label).
TOKEN_HINTS = [
    (r"hypersecu|hyp2003|hyperpki", "HyperPKI HYP2003", "Hypersecu"),
    (r"feitian|epass|ftsafe", "ePass2003", "Feitian"),
    (r"proxkey", "ProxKey", "Watchdata"),
    (r"watch ?data|wdnx|wdpk", "Watchdata token", "Watchdata"),
    (r"longmai|mtoken|cryptoid", "mToken CryptoID", "Longmai"),
    (r"trust ?key", "Trust Key", "Trust Key"),
    (r"safenet|etoken|aladdin", "SafeNet eToken", "Thales (SafeNet)"),
    (r"gemalto|idprime|thales", "Gemalto IDPrime", "Thales (Gemalto)"),
    (r"bit4id", "Bit4id", "Bit4id"),
    (r"innait|precision", "Precision Innait", "Precision Biometric"),
    (r"yubico|yubikey", "YubiKey (PIV)", "Yubico"),
    (r"softhsm", "SoftHSM (test token)", "SoftHSM"),
]

HINT_WORDS = ("pkcs11", "castle", "eps2003", "wdpkcs", "etpkcs", "etoken", "hypersecu",
              "mtoken", "cryptoid", "proxkey", "trustkey", "idprime", "bit4", "innait", "aetpkss",
              "asepkcs", "ykcs11", "softhsm", "signaturep11")
SKIP_WORDS = ("spy", "p11-kit", "libp11", "pkcs11-helper", "nss", "softokn", "freebl", "jpkcs", "pkcs12",
              "pkcs7", "pkcs1.", "libpkcs1")
EXTS = (".dll", ".dylib", ".so")


def _platform():
    if sys.platform.startswith("darwin"):
        return "darwin"
    if sys.platform.startswith("win"):
        return "win32"
    return "linux"


def _search_dirs():
    plat = _platform()
    if plat == "win32":
        win = os.environ.get("SystemRoot", r"C:\Windows")
        pf = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
        dirs = [os.path.join(win, "System32")]
        for p in filter(None, pf):
            dirs += glob.glob(os.path.join(p, "*")) + glob.glob(os.path.join(p, "*", "*")) + \
                glob.glob(os.path.join(p, "*", "*", "*"))
        return dirs
    if plat == "darwin":
        return (["/usr/local/lib", "/opt/homebrew/lib", "/usr/lib", "/Library/OpenSC/lib"]
                + glob.glob("/usr/local/lib/*") + glob.glob("/opt/homebrew/lib/*")
                + glob.glob("/Library/*") + glob.glob("/Library/*/*") + glob.glob("/Library/*/lib")
                + glob.glob("/Library/Frameworks/*.framework/Versions/*")
                + glob.glob("/Applications/*.app/Contents/MacOS") + glob.glob("/Applications/*.app/Contents/Frameworks")
                + glob.glob("/Applications/*.app/Contents/Resources") + glob.glob("/Applications/*/*.app/Contents/MacOS"))
    return (["/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
             "/opt/CryptoIDE/lib", "/usr/lib/WatchData/ProxKey/lib", "/usr/lib/bit4id"]
            + glob.glob("/usr/lib/*/lib") + glob.glob("/opt/*/lib") + glob.glob("/usr/lib/softhsm")
            + glob.glob("/usr/local/lib/softhsm") + glob.glob("/usr/lib/*/pkcs11"))


def _is_lib(name):
    low = name.lower()
    return low.endswith(EXTS) or re.search(r"\.so(\.\d+)+$", low) is not None


def brand_for_library(path):
    name = os.path.basename(path).lower()
    for brand, vendor, files in BRANDS:
        if name in files:
            return brand, vendor
    return None, None


def brand_for_token(manufacturer="", model="", label="", lib_path=""):
    """Best guess of the token's brand, from what it reports and its driver."""
    text = " ".join([manufacturer or "", model or "", label or ""]).lower()
    for pattern, brand, vendor in TOKEN_HINTS:
        if re.search(pattern, text):
            return brand, vendor
    b, v = brand_for_library(lib_path) if lib_path else (None, None)
    if b and not b.startswith("OpenSC"):
        return b, v
    return (manufacturer or "USB token").strip(), (manufacturer or "").strip()


def candidate_libraries():
    """Existing PKCS#11 driver libraries on this computer, known vendor drivers first."""
    found = []
    for var in ("DSCSIGN_PKCS11_LIB", "DSCSIGN_PKCS11_LIBS", "TOKENSIGN_PKCS11_LIB", "TOKENSIGN_PKCS11_LIBS"):
        val = os.environ.get(var)
        if val:
            found += [p for p in val.split(os.pathsep) if p]
    known = {f for _, _, files in BRANDS for f in files}
    hinted = []
    seen_dirs = set()
    for d in _search_dirs():
        rd = os.path.realpath(d)
        if rd in seen_dirs or not os.path.isdir(rd):
            continue
        seen_dirs.add(rd)
        try:
            names = os.listdir(rd)
        except OSError:
            continue
        for n in names:
            if not _is_lib(n):
                continue
            low = n.lower()
            if any(s in low for s in SKIP_WORDS):
                continue
            full = os.path.join(d, n)
            if low in known:
                found.append(full)
            elif any(h in low for h in HINT_WORDS) or re.search(r"(^|[_\-.])p11([_\-.]|$)|p11\.(dll|so|dylib)$", low):
                hinted.append(full)
    # Generic drivers (OpenSC, SoftHSM) after the vendor ones.
    def rank(p):
        b, _ = brand_for_library(p)
        return 2 if b and (b.startswith("OpenSC") or b.startswith("SoftHSM")) else 0
    found.sort(key=rank)
    out, seen = [], set()
    for p in found + hinted:
        try:
            rp = os.path.realpath(p)
        except OSError:
            continue
        if rp not in seen and os.path.isfile(rp):
            seen.add(rp)
            out.append(p)
    return out
