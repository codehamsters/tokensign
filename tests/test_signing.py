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
