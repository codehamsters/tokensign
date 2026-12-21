"""Local signing app. Runs only on 127.0.0.1; every API call must carry the
random session key embedded in the page, so other websites can't drive it."""
import base64
import io
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
import webbrowser

from flask import Flask, abort, jsonify, request, send_file

from . import core, libs

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
KEY = secrets.token_urlsafe(24)
DOCS = {}  # id -> {"name", "data"}; in memory only, gone when the app stops
STATE = {"lib": None, "last_ping": None, "started": time.time()}
_lock = threading.Lock()  # one token operation at a time


@app.before_request
def guard():
    host = (request.host or "").split(":")[0]
    if host not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.path.startswith("/api/"):
        given = request.headers.get("X-Key") or (
            request.args.get("k") if request.method == "GET" else None)  # <img> can't set headers
        if not given or not secrets.compare_digest(given, KEY):
            abort(403)


@app.errorhandler(core.TokenError)
def token_error(e):
    return jsonify(error=str(e)), 400


@app.get("/")
def index():
    from importlib.resources import files
    html = (files("tokensign") / "static" / "index.html").read_text(encoding="utf-8")
    resp = app.response_class(html.replace("__KEY__", KEY), mimetype="text/html")
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/api/libs")
def api_libs():
    out = []
    for p in ([STATE["lib"]] if STATE["lib"] else []) + libs.candidate_libraries():
        if any(o["path"] == p for o in out):
            continue
        try:
            with _lock:
                tokens = core.list_tokens(p)
            out.append({"path": p, "tokens": tokens})
        except core.TokenError as e:
            out.append({"path": p, "tokens": [], "error": str(e)})
    out.sort(key=lambda o: not o["tokens"])
    return jsonify(out)


def _all_libs():
    seen, out = set(), []
    for p in ([STATE["lib"]] if STATE["lib"] else []) + libs.candidate_libraries():
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


@app.get("/api/ids")
def api_ids():
    """Every signing certificate we can reach, like Adobe's Digital ID list:
    tokens through their PKCS#11 drivers first, then the OS certificate store
    (Windows store / macOS keychain), which covers any token whose driver is
    installed even when we don't know its PKCS#11 library."""
    from . import oscert
    ids, seen, errors = [], set(), []
    with _lock:
        for lib in _all_libs():
            try:
                tokens = core.list_tokens(lib)
            except core.TokenError as e:
                errors.append(str(e))
                continue
            for t in tokens:
                try:
                    certs = core.list_certs(lib, t["slot"])
                except core.TokenError as e:
                    errors.append(str(e))
                    continue
                brand, vendor = libs.brand_for_token(t["manufacturer"], t["model"], t["label"], lib)
                for c in certs:
                    k = (c["issuer"], c["serial"])
                    if not c["can_sign"] or k in seen:
                        continue
                    seen.add(k)
                    ids.append(dict(c, backend="pkcs11", lib=lib, slot=t["slot"], brand=brand, vendor=vendor,
                                    token=t["label"] or brand))
        try:
            store = oscert.list_identities()
        except Exception as e:  # noqa: BLE001
            store = []
            errors.append(str(e))
        for thumb, der in store:
            c = core.describe_cert(der)
            k = (c["issuer"], c["serial"])
            if c["is_ca"] or not c["can_sign"] or k in seen:
                continue
            seen.add(k)
            ids.append(dict(c, backend="store", id=thumb, token=oscert.store_name(),
                            brand=oscert.store_name(), vendor=""))
    if not ids and errors:
        return jsonify(error=errors[0]), 400
    ids.sort(key=lambda c: (c["expired"], c["backend"] != "pkcs11"))
    return jsonify(ids)


def _doc_info(did):
    d = DOCS[did]
    try:
        sigs = core.verify_pdf(d["data"])
    except Exception:  # noqa: BLE001
        sigs = []
    try:
        sig_fields = core.list_sig_fields(d["data"])
    except Exception:  # noqa: BLE001
        sig_fields = []
    return {"id": did, "name": d["name"], "pages": core.page_sizes(d["data"]), "signatures": sigs,
            "fields": sig_fields}


@app.get("/api/doc/<did>")
def api_doc(did):
    if did not in DOCS:
        abort(404)
    return jsonify(_doc_info(did))


@app.post("/api/ping")
def api_ping():
    STATE["last_ping"] = time.time()
    return jsonify(ok=True)


@app.post("/api/setlib")
def api_setlib():
    path = (request.get_json() or {}).get("lib", "").strip()
    with _lock:
        core.list_tokens(path)  # raises a readable error if it can't load
    STATE["lib"] = path
    return jsonify(ok=True)


@app.post("/api/certs")
def api_certs():
    j = request.get_json()
    with _lock:
        return jsonify(core.list_certs(j["lib"], int(j["slot"]), j.get("pin") or None))


@app.post("/api/upload")
def api_upload():
    f = request.files.get("pdf")
    if not f:
        abort(400)
    data = f.read()
    if not data.startswith(b"%PDF"):
        return jsonify(error="That file is not a PDF."), 400
    did = uuid.uuid4().hex
    DOCS[did] = {"name": os.path.basename(f.filename or "document.pdf"), "data": data}
    try:
        return jsonify(_doc_info(did))
    except Exception:  # noqa: BLE001
        DOCS.pop(did, None)
        return jsonify(error="Could not read that PDF."), 400


@app.get("/api/page/<did>/<int:n>")
def api_page(did, n):
    import pypdfium2 as pdfium
    d = DOCS.get(did) or abort(404)
    scale = min(max(float(request.args.get("scale", 1.5)), 0.2), 4.0)
    with core.PDFIUM_LOCK:
        doc = pdfium.PdfDocument(d["data"])
        try:
            if not 0 <= n < len(doc):
                abort(404)
            doc.init_forms()
            img = doc[n].render(scale=scale, may_draw_forms=True).to_pil()
        finally:
            doc.close()
    buf = io.BytesIO()
    img.save(buf, "PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png")


@app.post("/api/sign")
def api_sign():
    j = request.get_json()
    d = DOCS.get(j["id"]) or abort(404)
    kw = dict(page=int(j["page"]), box=j.get("box"), reason=j.get("reason"),
              location=j.get("location"), tsa_url=j.get("tsa") or None,
              field_name=j.get("field") or None)
    with _lock:
        if j.get("backend") == "store":
            out = core.sign_pdf_os(d["data"], thumbprint=j["cert"], **kw)
        else:
            out = core.sign_pdf(d["data"], lib_path=j["lib"], slot_id=int(j["slot"]),
                                pin=j.get("pin"), cert_id_hex=j["cert"], **kw)
    # Keep the signed version so the next signature is added on top of it.
    d["data"] = out
    name = d["name"]
    stem = name[:-4] if name.lower().endswith(".pdf") else name
    signed_name = stem if stem.endswith("-signed") else stem + "-signed"
    d["name"] = signed_name + ".pdf"
    return jsonify(name=d["name"], pdf=base64.b64encode(out).decode(),
                   signatures=core.verify_pdf(out), fields=core.list_sig_fields(out))


@app.post("/api/verify/<did>")
def api_verify(did):
    d = DOCS.get(did) or abort(404)
    return jsonify(core.verify_pdf(d["data"]))


def _free_port():
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def _open_window(url):
    """Open as an app window in Chrome or Edge when installed (also gives a real
    Save As dialog); otherwise use the default browser."""
    try:
        if sys.platform == "darwin":
            for app_name in ("Google Chrome", "Microsoft Edge", "Brave Browser"):
                if os.path.isdir(f"/Applications/{app_name}.app") or \
                        os.path.isdir(os.path.expanduser(f"~/Applications/{app_name}.app")):
                    subprocess.Popen(["open", "-na", app_name, "--args", f"--app={url}"])
                    return
        elif sys.platform.startswith("win"):
            pf = [os.environ.get(k, "") for k in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA")]
            for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
                for base in pf:
                    exe = os.path.join(base, rel)
                    if base and os.path.isfile(exe):
                        subprocess.Popen([exe, f"--app={url}"])
                        return
        else:
            for exe in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
                if shutil.which(exe):
                    subprocess.Popen([exe, f"--app={url}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return
    except OSError:
        pass
    webbrowser.open(url)


class Bridge:
    """Functions the page can call in the native window (window.pywebview.api)."""

    def __init__(self):
        self.window = None
        self._save_path = None

    def choose_save(self, suggested_name):
        """Native Save dialog, shown before the PIN like Adobe. Returns the file name or None."""
        import webview
        res = self.window.create_file_dialog(
            webview.FileDialog.SAVE, directory=os.path.expanduser("~/Documents"),
            save_filename=suggested_name, file_types=("PDF document (*.pdf)",))
        path = res[0] if isinstance(res, (list, tuple)) else res
        if not path:
            return None
        if not path.lower().endswith(".pdf"):
            path += ".pdf"
        self._save_path = path
        return os.path.basename(path)

    def save_signed(self, did):
        """Write the signed PDF to the place chosen in choose_save. Returns the file name."""
        d = DOCS.get(did)
        if not d or not self._save_path:
            raise ValueError("Nothing to save.")
        with open(self._save_path, "wb") as fh:
            fh.write(d["data"])
        name, self._save_path = os.path.basename(self._save_path), None
        return name


def _native_ok():
    """True when an in-app window (WebKit on Mac, WebView2 on Windows) can be shown."""
    if os.environ.get("DSCSIGN_BROWSER"):
        return False
    if not (sys.platform == "darwin" or sys.platform.startswith("win")):
        return False  # Linux keeps the browser window: GTK/Qt webviews aren't bundled
    try:
        import webview  # noqa: F401
        if sys.platform.startswith("win"):
            from webview.platforms import winforms
            # Without the Edge WebView2 runtime pywebview falls back to Internet Explorer.
            return winforms.renderer == "edgechromium"
        from webview.platforms import cocoa  # noqa: F401
        return True
    except Exception:
        return False


def _run_native(url):
    import webview
    bridge = Bridge()
    dark = False
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["defaults", "read", "-g", "AppleInterfaceStyle"],
                                 capture_output=True, text=True, timeout=2).stdout
            dark = "Dark" in out
        except (OSError, subprocess.SubprocessError):
            pass
    bridge.window = webview.create_window(
        "DSCSign", url, js_api=bridge, width=1180, height=820, min_size=(720, 520),
        background_color="#151513" if dark else "#fbfaf7", text_select=False)
    webview.start()  # blocks until the window is closed


def _watchdog():
    """Stop the app once its window has been closed for a while."""
    while True:
        time.sleep(5)
        last = STATE["last_ping"]
        if last is None and time.time() - STATE["started"] > 180:
            os._exit(0)
        if last is not None and time.time() - last > 30:
            os._exit(0)


def run(port=0, open_browser=True, lib=None, open_file=None, stay=False):
    STATE["lib"] = lib
    port = port or _free_port()
    url = f"http://127.0.0.1:{port}/"
    if open_file:
        did = uuid.uuid4().hex
        with open(open_file, "rb") as fh:
            DOCS[did] = {"name": os.path.basename(open_file), "data": fh.read()}
        url += f"?doc={did}"
    print(f"DSCSign is running at {url}  (it stops when you close its window)")
    import logging
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    if open_browser and not stay and _native_ok():
        threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, debug=False, threaded=True),
                         daemon=True).start()
        try:
            _run_native(url)
            os._exit(0)  # window closed: quit
        except Exception as e:  # noqa: BLE001 - any webview failure: use the browser instead
            print(f"In-app window unavailable ({e}); opening the browser.")
            _open_window(url)
            threading.Thread(target=_watchdog, daemon=True).start()
            while True:
                time.sleep(3600)
    if open_browser:
        threading.Timer(0.6, lambda: _open_window(url)).start()
    if not stay:
        threading.Thread(target=_watchdog, daemon=True).start()
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
