"""End-to-end test against SoftHSM2 acting as a USB token.
Run: tests/make_test_token.sh, then
SOFTHSM2_CONF=tests/.pki/softhsm2.conf pytest tests"""
import os
import pathlib

import pytest

from tokensign import core

PKI = pathlib.Path(__file__).parent / ".pki"
LIB = os.environ.get("SOFTHSM_LIB", "/usr/lib/softhsm/libsofthsm2.so")
pytestmark = pytest.mark.skipif(not (PKI / "softhsm2.conf").exists(), reason="run make_test_token.sh")


def _pdf():
    return (PKI / "test.pdf").read_bytes()


def _token():
    t = [t for t in core.list_tokens(LIB) if t["label"] == "TESTDSC"]
    assert t
    return t[0]["slot"]


def test_lists_signing_cert_without_pin():
    certs = core.list_certs(LIB, _token())
    assert [c["subject"] for c in certs] == ["ROHAN TEST"]
    assert certs[0]["can_sign"] and not certs[0]["expired"]


def test_sign_twice_and_verify():
    slot = _token()
    cid = core.list_certs(LIB, slot)[0]["id"]
    once = core.sign_pdf(_pdf(), lib_path=LIB, slot_id=slot, pin="1234", cert_id_hex=cid,
                         page=1, box=(350, 60, 560, 130), reason="Approved", location="Delhi")
    twice = core.sign_pdf(once, lib_path=LIB, slot_id=slot, pin="1234", cert_id_hex=cid,
                          page=0, box=None)
    roots = [(PKI / "ca.der").read_bytes()]
    res = core.verify_pdf(twice, roots)
    assert len(res) == 2
    assert all(r["intact"] and r["trusted"] for r in res)
    assert res[-1]["covers_whole_file"] == "ENTIRE_FILE"


def test_wrong_pin_is_friendly():
    slot = _token()
    cid = core.list_certs(LIB, slot)[0]["id"]
    with pytest.raises(core.TokenError, match="Wrong PIN"):
        core.sign_pdf(_pdf(), lib_path=LIB, slot_id=slot, pin="0000", cert_id_hex=cid)


def test_bad_page():
    slot = _token()
    cid = core.list_certs(LIB, slot)[0]["id"]
    with pytest.raises(core.TokenError, match="does not exist"):
        core.sign_pdf(_pdf(), lib_path=LIB, slot_id=slot, pin="1234", cert_id_hex=cid, page=9)


def _pdf_with_empty_field():
    import io
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields
    w = IncrementalPdfFileWriter(io.BytesIO(_pdf()))
    fields.append_signature_field(w, fields.SigFieldSpec("sigfield_form", on_page=1, box=(430, 259, 480, 279)))
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


def test_lists_and_fills_existing_signature_field():
    pdf = _pdf_with_empty_field()
    found = core.list_sig_fields(pdf)
    assert found == [{"name": "sigfield_form", "page": 1, "filled": False, "rect": [430.0, 259.0, 480.0, 279.0]}]
    slot = _token()
    cid = core.list_certs(LIB, slot)[0]["id"]
    out = core.sign_pdf(pdf, lib_path=LIB, slot_id=slot, pin="1234", cert_id_hex=cid, field_name="sigfield_form")
    res = core.verify_pdf(out, [(PKI / "ca.der").read_bytes()])
    assert [r["field"] for r in res] == ["sigfield_form"] and res[0]["intact"]
    assert core.list_sig_fields(out)[0]["filled"] is True
    with pytest.raises(core.TokenError, match="already signed"):
        core.sign_pdf(out, lib_path=LIB, slot_id=slot, pin="1234", cert_id_hex=cid, field_name="sigfield_form")


def test_adobe_date_format():
    import re
    assert re.fullmatch(r"\d{4}\.\d\d\.\d\d \d\d:\d\d:\d\d [+-]\d\d'\d\d'", core.adobe_date())
