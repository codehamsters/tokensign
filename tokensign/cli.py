"""Command line: dscsign list | sign | verify | web"""
import argparse
import getpass
import sys

from . import core, libs


def _pick_lib(arg):
    if arg:
        return arg
    c = libs.candidate_libraries()
    for path in c:
        try:
            if core.list_tokens(path):
                return path
        except core.TokenError:
            continue
    sys.exit("No token found. Plug it in, or pass --lib with your driver's PKCS#11 library "
             "(run 'dscsign libs' to see candidates).")


def _pick_slot(lib, arg):
    tokens = core.list_tokens(lib)
    if not tokens:
        sys.exit("No token is plugged in.")
    if arg is None:
        return tokens[0]["slot"]
    for t in tokens:
        if str(t["slot"]) == str(arg) or t["label"] == arg:
            return t["slot"]
    sys.exit(f"No token matches {arg!r}.")


def main(argv=None):
    # pythonw.exe (Windows, no console window) has no stdout/stderr.
    import os
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")
    ap = argparse.ArgumentParser(prog="dscsign", description="Sign PDFs with your USB token.")
    ap.add_argument("--lib", help="path to the token's PKCS#11 library")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("libs", help="show PKCS#11 libraries found on this computer")
    sub.add_parser("window-check", help="say whether the in-app window can be used")
    sub.add_parser("list", help="show tokens and the certificates on them")
    s = sub.add_parser("sign", help="sign a PDF")
    s.add_argument("pdf")
    s.add_argument("-o", "--output", help="output file (default: <name>-signed.pdf)")
    s.add_argument("--token", help="token label or slot number (default: first)")
    s.add_argument("--cert", help="certificate id from 'dscsign list' (default: first signing cert)")
    s.add_argument("--page", type=int, default=-1, help="page number, 1-based; -1 = last page (default)")
    s.add_argument("--box", help="x1,y1,x2,y2 in points from bottom-left (default: bottom-right corner)")
    s.add_argument("--invisible", action="store_true", help="no visible signature box")
    s.add_argument("--reason")
    s.add_argument("--location")
    s.add_argument("--tsa", help="timestamp server URL, e.g. http://timestamp.digicert.com")
    v = sub.add_parser("verify", help="check the signatures in a PDF")
    v.add_argument("pdf")
    w = sub.add_parser("web", help="open the signing app (default)")
    w.add_argument("pdf", nargs="?", help="a PDF to open")
    w.add_argument("--port", type=int, default=0, help="default: any free port")
    w.add_argument("--no-browser", action="store_true")
    w.add_argument("--stay", action="store_true", help="keep running after the window closes")
    argv = sys.argv[1:] if argv is None else argv
    # No command, or just a PDF (double-click / Open With): open the app.
    if not argv or (len(argv) == 1 and argv[0].lower().endswith(".pdf")):
        argv = ["web"] + argv
    a = ap.parse_args(argv)

    try:
        if a.cmd == "window-check":
            # Fails loudly if the window's parts are missing from the build (used by CI).
            if sys.platform == "darwin":
                from webview.platforms import cocoa  # noqa: F401
            elif sys.platform.startswith("win"):
                from webview.platforms import winforms
                print("Windows renderer: " + winforms.renderer)
            from .web import _native_ok
            print("in-app window: " + ("yes" if _native_ok() else "no, the browser is used"))
            return
        if a.cmd == "libs":
            for p in libs.candidate_libraries():
                try:
                    n = len(core.list_tokens(p))
                    print(f"{p}  ({n} token{'s' if n != 1 else ''} plugged in)")
                except core.TokenError as e:
                    print(f"{p}  (failed to load: {e})")
        elif a.cmd == "list":
            lib = _pick_lib(a.lib)
            print(f"Driver: {lib}")
            for t in core.list_tokens(lib):
                brand, _ = libs.brand_for_token(t["manufacturer"], t["model"], t["label"], lib)
                print(f"\n{brand} token '{t['label']}' (slot {t['slot']}, {t['manufacturer']} {t['model']})")
                for c in core.list_certs(lib, t["slot"]):
                    flags = [] if c["can_sign"] else ["not for signing"]
                    if c["expired"]:
                        flags.append("EXPIRED")
                    print(f"  id={c['id']}  {c['subject']}  issued by {c['issuer']}  "
                          f"valid to {c['not_after'][:10]}  {' '.join(flags)}")
            from . import oscert
            store = oscert.list_identities()
            if store:
                print(f"\n{oscert.store_name()} (any token whose driver is installed):")
                for thumb, der in store:
                    c = core.describe_cert(der)
                    if c["can_sign"] and not c["is_ca"]:
                        print(f"  store:{thumb}  {c['subject']}  issued by {c['issuer']}  "
                              f"valid to {c['not_after'][:10]}{'  EXPIRED' if c['expired'] else ''}")
        elif a.cmd == "sign":
            cert = a.cert or ""
            lib = slot = None
            if not cert.startswith("store:"):
                lib = _pick_lib(a.lib)
                slot = _pick_slot(lib, a.token)
            if not cert:
                usable = [c for c in core.list_certs(lib, slot) if c["can_sign"] and not c["expired"]]
                if not usable:
                    sys.exit("No valid signing certificate on this token.")
                cert = usable[0]["id"]
                print(f"Signing as {usable[0]['subject']}")
            data = open(a.pdf, "rb").read()
            pages = core.page_sizes(data)
            page = len(pages) - 1 if a.page == -1 else a.page - 1
            box = None
            if not a.invisible:
                if a.box:
                    box = tuple(float(x) for x in a.box.split(","))
                else:
                    x0, y0, x1, _ = pages[page]["mediabox"]
                    box = (x1 - 230, y0 + 40, x1 - 30, y0 + 105)
            kw = dict(page=page, box=box, reason=a.reason, location=a.location, tsa_url=a.tsa)
            if cert.startswith("store:"):
                print("Your token's PIN window will appear.")
                out = core.sign_pdf_os(data, thumbprint=cert[6:], **kw)
            else:
                pin = getpass.getpass("Token PIN: ")
                out = core.sign_pdf(data, lib_path=lib, slot_id=slot, pin=pin, cert_id_hex=cert, **kw)
            base = a.pdf[:-4] if a.pdf.lower().endswith(".pdf") else a.pdf
            dest = a.output or base + "-signed.pdf"
            open(dest, "wb").write(out)
            print(f"Signed: {dest}")
        elif a.cmd == "verify":
            for r in core.verify_pdf(open(a.pdf, "rb").read()):
                print(r)
        elif a.cmd == "web":
            from .web import run
            run(port=a.port, open_browser=not a.no_browser, lib=a.lib, open_file=a.pdf, stay=a.stay)
    except core.TokenError as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
