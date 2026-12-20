"""Signing through the OS certificate store (Windows store / macOS keychain).
CI puts a software certificate there and passes its SHA-1 thumbprint in
TOKENSIGN_TEST_THUMB; skipped elsewhere."""
import os
import pathlib

import pytest

from tokensign import core, oscert

THUMB = os.environ.get("TOKENSIGN_TEST_THUMB", "").lower()
pytestmark = pytest.mark.skipif(not THUMB, reason="no test certificate in the OS store")


def _pdf():
    from reportlab.pdfgen import canvas
    import io
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 750, "store test")
    c.showPage()
    c.save()
    return buf.getvalue()


def test_store_lists_cert():
    assert THUMB in [t for t, _ in oscert.list_identities()]


def test_store_sign_and_verify():
    out = core.sign_pdf_os(_pdf(), thumbprint=THUMB, page=0, box=(300, 60, 540, 130),
                           reason="CI", location="Runner")
    res = core.verify_pdf(out)
    assert len(res) == 1 and res[0]["intact"]
    pathlib.Path(os.environ.get("RUNNER_TEMP", "."), "store-signed.pdf").write_bytes(out)
