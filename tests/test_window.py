"""The in-app window's save bridge (no real window needed)."""
import sys
import types

from tokensign import web


class FakeWindow:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def create_file_dialog(self, kind, **kw):
        self.calls.append((kind, kw))
        return self.answer


def _fake_webview(monkeypatch):
    mod = types.ModuleType("webview")
    mod.FileDialog = types.SimpleNamespace(SAVE=30)
    monkeypatch.setitem(sys.modules, "webview", mod)


def test_save_writes_signed_pdf_where_chosen(tmp_path, monkeypatch):
    _fake_webview(monkeypatch)
    web.DOCS["d1"] = {"name": "a-signed.pdf", "data": b"%PDF-signed"}
    b = web.Bridge()
    b.window = FakeWindow((str(tmp_path / "out"),))  # no extension typed
    assert b.choose_save("a-signed.pdf") == "out.pdf"
    assert b.window.calls[0][1]["save_filename"] == "a-signed.pdf"
    assert b.save_signed("d1") == "out.pdf"
    assert (tmp_path / "out.pdf").read_bytes() == b"%PDF-signed"


def test_cancelled_save_returns_none(monkeypatch):
    _fake_webview(monkeypatch)
    b = web.Bridge()
    b.window = FakeWindow(None)
    assert b.choose_save("x.pdf") is None


def test_linux_uses_browser(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    assert web._native_ok() is False
