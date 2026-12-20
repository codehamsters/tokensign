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
                            "version of TokenSign: it also runs on Apple Silicon Macs through Rosetta.")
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


def _fit(text, font, max_w, max_size, min_size=4):
    from reportlab.pdfbase.pdfmetrics import stringWidth
    size = max_size
    while size > min_size and stringWidth(text, font, size) > max_w:
        size -= 0.25
    return size


def _wrap_name(name, font, max_w, size):
    """Split a long name over at most two lines."""
    from reportlab.pdfbase.pdfmetrics import stringWidth
    words = name.split()
    if len(words) < 2 or _fit(name, font, max_w, size) >= size * 0.6:
        return [name]
    best = min(range(1, len(words)), key=lambda i: max(
        stringWidth(" ".join(words[:i]), font, size), stringWidth(" ".join(words[i:]), font, size)))
    return [" ".join(words[:best]), " ".join(words[best:])]


def appearance_pdf(width, height, name, lines):
    """Adobe-style appearance: the signer's name large on the left, the details
    small on the right (stacked when the box is narrow). Returns PDF bytes."""
    from reportlab.pdfgen import canvas
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(width, height))
    pad = max(2.0, min(width, height) * 0.06)
    two_col = width >= 1.8 * height
    if two_col:
        name_box = (pad, pad, width / 2 - pad * 3, height - 2 * pad)
        text_box = (width / 2, pad, width / 2 - pad, height - 2 * pad)
    else:
        name_box = (pad, height * 0.55, width - 2 * pad, height * 0.45 - pad)
        text_box = (pad, pad, width - 2 * pad, height * 0.55 - pad)

    # name
    x, y, w, h = name_box
    size = min(h * 0.5, 28)
    name_lines = _wrap_name(name, "Helvetica-Bold", w, size)
    size = min(_fit(l, "Helvetica-Bold", w, size) for l in name_lines)
    size = min(size, h / (len(name_lines) * 1.15))
    total = size * 1.15 * len(name_lines)
    ty = y + (h + total) / 2 - size
    c.setFont("Helvetica-Bold", size)
    for l in name_lines:
        c.drawString(x, ty, l)
        ty -= size * 1.15

    # details
    x, y, w, h = text_box
    size = min(h / (len(lines) * 1.25), 9)
    size = min([size] + [_fit(l, "Helvetica", w, size) for l in lines])
    total = size * 1.25 * len(lines)
    ty = y + (h + total) / 2 - size
    c.setFont("Helvetica", size)
    for l in lines:
        c.drawString(x, ty, l)
        ty -= size * 1.25
    c.showPage()
    c.save()
    return buf.getvalue()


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
    reader_check = PdfFileReader(io.BytesIO(pdf_bytes))
    if reader_check.encrypted:
        raise TokenError("This PDF is password-protected. Remove the password first.")
    n_pages = int(reader_check.root["/Pages"]["/Count"])
    if not 0 <= page < n_pages:
        raise TokenError(f"Page {page + 1} does not exist (the PDF has {n_pages}).")

    existing = len(list(fields.enumerate_sig_fields(reader_check)))
    field_name = field_name or f"Signature{existing + 1}"
    meta = signers.PdfSignatureMetadata(
        field_name=field_name, reason=reason or None, location=location or None,
        subfilter=fields.SigSeedSubFilter.PADES, md_algorithm="sha256")

    now = datetime.now().astimezone().strftime("%d-%m-%Y %H:%M:%S %Z").strip()
    signer_name = _name(signer.signing_cert.subject)
    lines = [f"Digitally signed by {signer_name}", f"Date: {now}"]
    if reason:
        lines.append("Reason: " + reason)
    if location:
        lines.append("Location: " + location)
    style = None
    tmp = None
    if box and show_text:
        import os
        import tempfile
        bw, bh = abs(box[2] - box[0]), abs(box[3] - box[1])
        fd, tmp = tempfile.mkstemp(suffix=".pdf")
        with os.fdopen(fd, "wb") as fh:
            fh.write(appearance_pdf(bw, bh, signer_name, lines))
        style = StaticStampStyle.from_pdf_file(tmp, border_width=0)
    elif box:
        style = TextStampStyle(stamp_text="", border_width=0)

    stamper = timestamps.HTTPTimeStamper(tsa_url) if tsa_url else None
    spec = fields.SigFieldSpec(sig_field_name=field_name, on_page=page,
                               box=tuple(box) if box else None)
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
