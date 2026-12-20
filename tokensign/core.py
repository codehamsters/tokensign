"""Token access and PDF signing. The private key never leaves the token:
the token computes the signature, we only send it the document hash."""
import io
import sys
import warnings
from datetime import datetime, timezone

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

import pkcs11
from pkcs11 import Attribute, ObjectClass
from pkcs11.exceptions import PKCS11Error, PinIncorrect, PinLocked
from asn1crypto import x509

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, timestamps
from pyhanko.sign.pkcs11 import PKCS11Signer
from pyhanko.stamp import StaticStampStyle, TextStampStyle

_LIBS = {}
import threading
PDFIUM_LOCK = threading.RLock()  # pdfium is not thread-safe


class TokenError(Exception):
    """An error with a message that is safe and useful to show the user."""


def _lib(path):
    if path not in _LIBS:
        try:
            _LIBS[path] = pkcs11.lib(path)
        except Exception as e:  # noqa: BLE001
            msg = f"Could not load the token driver {path}: {e}"
            if "193" in str(e) or "not a valid win32" in str(e).lower():
                msg += (" The driver and Python are different bit versions (32 vs 64-bit). "
                        "Use the 64-bit driver from System32, or install 32-bit Python.")
            elif "architecture" in str(e) or "mach-o" in str(e).lower():
                if getattr(sys, "frozen", False):
                    msg += (" This token driver is built for Intel Macs. Download the 'Mac (Intel)' "
                            "version of DSCSign: it also runs on Apple Silicon Macs through Rosetta.")
                else:
                    msg += (" The driver was built for a different chip than this Python. "
                            "On Apple Silicon, re-run the installer with --intel to use it under Rosetta.")
            raise TokenError(msg)
    return _LIBS[path]


def list_tokens(lib_path):
    out = []
    for slot in _lib(lib_path).get_slots(token_present=True):
        try:
            t = slot.get_token()
        except PKCS11Error:
            continue
        if not (t.flags & pkcs11.TokenFlag.TOKEN_INITIALIZED):
            continue
        out.append({
            "slot": slot.slot_id,
            "label": t.label.strip(),
            "manufacturer": t.manufacturer_id.strip(),
            "model": t.model.strip(),
            "serial": t.serial.decode(errors="replace").strip() if isinstance(t.serial, bytes) else str(t.serial).strip(),
        })
    return out


def _token(lib_path, slot_id):
    for slot in _lib(lib_path).get_slots(token_present=True):
        if slot.slot_id == slot_id:
            return slot.get_token()
    raise TokenError("Token not found. Is it plugged in?")


def _open(token, pin):
    try:
        return token.open(user_pin=pin) if pin else token.open()
    except PinIncorrect:
        raise TokenError("Wrong PIN. Careful: tokens lock after a few wrong tries.")
    except PinLocked:
        raise TokenError("This token's PIN is locked. Unlock it with the token vendor's tool.")
    except PKCS11Error as e:
        raise TokenError(f"Could not open the token: {type(e).__name__}")


def _name(name_obj):
    n = name_obj.native
    return n.get("common_name") or n.get("organization_name") or name_obj.human_friendly


def describe_cert(der):
    c = x509.Certificate.load(der)
    ku = c.key_usage_value.native if c.key_usage_value else set()
    na = c["tbs_certificate"]["validity"]["not_after"].native
    return {
        "subject": _name(c.subject),
        "subject_full": c.subject.human_friendly,
        "issuer": _name(c.issuer),
        "serial": format(c.serial_number, "X"),
        "not_after": na.isoformat(),
        "expired": na < datetime.now(timezone.utc),
        "can_sign": (not ku) or bool({"digital_signature", "non_repudiation"} & set(ku)),
        "is_ca": bool(c.ca),
    }


def list_certs(lib_path, slot_id, pin=None):
    """List signing certificates on the token. Most tokens show certificates
    without the PIN; if none are visible we retry after logging in."""
    token = _token(lib_path, slot_id)
    certs = []
    for attempt_pin in ([None, pin] if pin else [None]):
        with _open(token, attempt_pin) as s:
            keys = {k[Attribute.ID] for k in s.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY})} if attempt_pin else None
            for obj in s.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
                info = describe_cert(obj[Attribute.VALUE])
                if info["is_ca"]:
                    continue
                cid = obj[Attribute.ID]
                info.update(id=cid.hex(), label=obj[Attribute.LABEL],
                            has_key=None if keys is None else cid in keys)
                certs.append(info)
        if certs:
            break
    certs.sort(key=lambda c: (not c["can_sign"], c["expired"], c["has_key"] is False))
    return certs


def _wrap(text, font, size, max_w):
    """Greedy word wrap; very long words are split by characters."""
    from reportlab.pdfbase.pdfmetrics import stringWidth
    out = []
    for para in text.split("\n"):
        line = ""
        for word in para.split(" "):
            cand = (line + " " + word).strip()
            if stringWidth(cand, font, size) <= max_w or not line:
                line = cand
            else:
                out.append(line)
                line = word
            while stringWidth(line, font, size) > max_w and len(line) > 1:
                cut = len(line)
                while cut > 1 and stringWidth(line[:cut], font, size) > max_w:
                    cut -= 1
                out.append(line[:cut])
                line = line[cut:]
        out.append(line)
    return out


def _fit_block(text, font, max_w, max_h, max_size, leading=1.15, min_size=2.5):
    """Largest font size at which text, wrapped to max_w, fits in max_h."""
    size = max_size
    while size > min_size:
        lines = _wrap(text, font, size, max_w)
        if len(lines) * size * leading <= max_h:
            return size, lines
        size -= 0.25
    return min_size, _wrap(text, font, min_size, max_w)


def adobe_date(dt=None):
    """Date the way Acrobat prints it: 2026.12.19 20:11:17 +05'30'."""
    dt = (dt or datetime.now()).astimezone()
    off = dt.utcoffset()
    mins = int(off.total_seconds() // 60) if off else 0
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return dt.strftime("%Y.%m.%d %H:%M:%S ") + f"{sign}{mins // 60:02d}'{mins % 60:02d}'"


def appearance_pdf(width, height, name, details):
    """Signature appearance laid out like Adobe Acrobat's default: the signer's
    name on the left, and "Digitally signed by ... Date: ..." in small type on
    the right (stacked when the box is tall and narrow). Returns PDF bytes."""
    from reportlab.pdfgen import canvas
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(width, height))
    pad = max(0.8, min(width, height) * 0.04)
    if width >= 1.5 * height:
        name_box = (pad, pad, width * 0.5 - pad * 1.5, height - 2 * pad)
        text_box = (width * 0.5, pad, width * 0.5 - pad, height - 2 * pad)
    else:
        name_box = (pad, height * 0.5, width - 2 * pad, height * 0.5 - pad)
        text_box = (pad, pad, width - 2 * pad, height * 0.5 - pad)
    for (x, y, w, h), text, font, max_size in (
            (name_box, name, "Helvetica", 30),
            (text_box, details, "Helvetica", 11)):
        size, lines = _fit_block(text, font, w, h, max_size)
        lead = size * 1.15
        ty = y + (h + lead * len(lines)) / 2 - size
        c.setFont(font, size)
        for line in lines:
            c.drawString(x, ty, line)
            ty -= lead
    c.showPage()
    c.save()
    return buf.getvalue()


def _page_index_of(reader, widget_ref):
    n = int(reader.root["/Pages"]["/Count"])
    for i in range(n):
        page_ref = reader.find_page_for_modification(i)[0]
        annots = page_ref.get_object().get("/Annots")
        if annots is None:
            continue
        for a in annots.get_object() if hasattr(annots, "get_object") else annots:
            if getattr(a, "idnum", None) == widget_ref.idnum:
                return i
    return None


def list_sig_fields(pdf_bytes):
    """Signature fields already in the PDF (like the boxes on MCA/GST forms),
    so they can be clicked to sign, as in Adobe."""
    r = PdfFileReader(io.BytesIO(pdf_bytes), strict=False)
    if r.encrypted:
        return []
    out = []
    for name, value, ref in fields.enumerate_sig_fields(r, filled_status=None):
        fo = ref.get_object()
        widget_ref = ref
        if "/Rect" not in fo and fo.get("/Kids"):
            widget_ref = fo["/Kids"][0]
        w = widget_ref.get_object()
        rect = [float(v) for v in w.get("/Rect", [0, 0, 0, 0])]
        if abs(rect[2] - rect[0]) < 1 or abs(rect[3] - rect[1]) < 1:
            continue  # invisible field
        page = _page_index_of(r, widget_ref)
        if page is None:
            continue
        out.append({"name": name, "page": page, "filled": value is not None,
                    "rect": [min(rect[0], rect[2]), min(rect[1], rect[3]),
                             max(rect[0], rect[2]), max(rect[1], rect[3])]})
    return out


def page_sizes(pdf_bytes):
    """Per page: mediabox (x0, y0, x1, y1) in points and rotation in degrees."""
    import pypdfium2 as pdfium
    with PDFIUM_LOCK:
        doc = pdfium.PdfDocument(pdf_bytes)
        try:
            return [{"mediabox": list(doc[i].get_mediabox()), "rotation": doc[i].get_rotation()}
                    for i in range(len(doc))]
        finally:
            doc.close()


def sign_pdf(pdf_bytes, *, lib_path, slot_id, pin, cert_id_hex, **kw):
    """Sign with a certificate on a token reached through its PKCS#11 driver.

    kw: page (0-based), box (x1, y1, x2, y2 in PDF points from the bottom-left,
    None = invisible), reason, location, tsa_url, field_name, show_text."""
    if not pin:
        raise TokenError("Enter the token PIN.")
    token = _token(lib_path, slot_id)
    cert_id = bytes.fromhex(cert_id_hex)
    with _open(token, pin) as session:
        try:
            signer = PKCS11Signer(session, cert_id=cert_id, key_id=cert_id,
                                  other_certs_to_pull=None)
            signer.signing_cert  # fail early if the cert is missing
        except Exception as e:  # noqa: BLE001
            raise TokenError(f"Could not use that certificate's key on the token: {e}")
        return _sign_with(signer, pdf_bytes, **kw)


def sign_pdf_os(pdf_bytes, *, thumbprint, **kw):
    """Sign with a certificate from the Windows certificate store or macOS keychain.
    The token's own PIN window appears, as with Adobe."""
    from . import oscert
    try:
        signer = oscert.make_signer(thumbprint)
        return _sign_with(signer, pdf_bytes, **kw)
    except oscert.StoreError as e:
        raise TokenError(str(e))


def _sign_with(signer, pdf_bytes, *, page=0, box=None, reason=None, location=None,
               tsa_url=None, field_name=None, show_text=True):
    """field_name: an existing empty signature field to fill (box/page then come
    from the field); otherwise a new field is made at box on page."""
    reader_check = PdfFileReader(io.BytesIO(pdf_bytes), strict=False)
    if reader_check.encrypted:
        raise TokenError("This PDF is password-protected. Remove the password first.")
    n_pages = int(reader_check.root["/Pages"]["/Count"])

    use_existing = False
    if field_name:
        match = [f for f in list_sig_fields(pdf_bytes) if f["name"] == field_name]
        if not match:
            raise TokenError(f"The signature field '{field_name}' was not found in this PDF.")
        if match[0]["filled"]:
            raise TokenError("That signature field is already signed.")
        box, page, use_existing = match[0]["rect"], match[0]["page"], True
    if not 0 <= page < n_pages:
        raise TokenError(f"Page {page + 1} does not exist (the PDF has {n_pages}).")

    existing_names = {name for name, _, _ in fields.enumerate_sig_fields(reader_check, filled_status=None)}
    if not field_name:
        k = len(existing_names) + 1
        while f"Signature{k}" in existing_names:
            k += 1
        field_name = f"Signature{k}"
    meta = signers.PdfSignatureMetadata(
        field_name=field_name, reason=reason or None, location=location or None,
        subfilter=fields.SigSeedSubFilter.PADES, md_algorithm="sha256")

    signer_name = _name(signer.signing_cert.subject)
    details = f"Digitally signed by {signer_name}\nDate: {adobe_date()}"
    if reason:
        details += "\nReason: " + reason
    if location:
        details += "\nLocation: " + location
    style = None
    tmp = None
    if box and show_text:
        import os
        import tempfile
        bw, bh = abs(box[2] - box[0]), abs(box[3] - box[1])
        fd, tmp = tempfile.mkstemp(suffix=".pdf")
        with os.fdopen(fd, "wb") as fh:
            fh.write(appearance_pdf(bw, bh, signer_name, details))
        style = StaticStampStyle.from_pdf_file(tmp, border_width=0)
    elif box:
        style = TextStampStyle(stamp_text="", border_width=0)

    stamper = timestamps.HTTPTimeStamper(tsa_url) if tsa_url else None
    spec = None if use_existing else fields.SigFieldSpec(
        sig_field_name=field_name, on_page=page, box=tuple(box) if box else None)
    pdf_signer = signers.PdfSigner(meta, signer=signer, stamp_style=style,
                                   timestamper=stamper, new_field_spec=spec)
    w = IncrementalPdfFileWriter(io.BytesIO(pdf_bytes), strict=False)
    out = io.BytesIO()
    try:
        pdf_signer.sign_pdf(w, output=out)
    except PKCS11Error as e:
        raise TokenError(f"The token refused to sign: {type(e).__name__}")
    except Exception as e:  # noqa: BLE001
        if tsa_url and "timestamp" in str(e).lower():
            raise TokenError(f"Timestamp server failed ({tsa_url}): {e}")
        raise
    finally:
        if tmp:
            import os
            os.unlink(tmp)
    return out.getvalue()


def verify_pdf(pdf_bytes, trust_roots_der=()):
    """Return a summary of each signature: intact, signer, time, trusted."""
    import logging
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    roots = [x509.Certificate.load(d) for d in trust_roots_der]
    vc = ValidationContext(trust_roots=roots, allow_fetching=False) if roots else None
    r = PdfFileReader(io.BytesIO(pdf_bytes))
    res = []
    for sig in r.embedded_signatures:
        st = validate_pdf_signature(sig, vc) if vc else validate_pdf_signature(sig)
        res.append({
            "field": sig.field_name,
            "signer": _name(sig.signer_cert.subject),
            "intact": st.intact and st.valid,
            "covers_whole_file": st.coverage.name,
            "trusted": st.trusted,
            "signing_time": str(st.signer_reported_dt),
            "timestamped": st.timestamp_validity is not None,
        })
    return res
