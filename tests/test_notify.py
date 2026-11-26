"""Webhook payload building and delivery behaviour."""

from __future__ import annotations

from detector.notify import build_payload, send_alert


class _FakeResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        self.text = "ok" if status_code < 400 else "error"


def test_discord_payload() -> None:
    assert build_payload("discord", "", "hello") == {"content": "hello"}


def test_slack_payload() -> None:
    assert build_payload("slack", "", "hello") == {"text": "hello"}


def test_telegram_extracts_chat_id() -> None:
    url = "https://api.telegram.org/botTOKEN/sendMessage?chat_id=12345"
    assert build_payload("telegram", url, "hello") == {"text": "hello", "chat_id": "12345"}


def test_unknown_type_falls_back_to_text() -> None:
    assert build_payload("rocket", "", "hello") == {"text": "hello"}


def test_empty_url_skips_delivery(monkeypatch) -> None:
    called = []

    def fake_post(*args, **kwargs):
        called.append(args)
        return _FakeResponse(200)

    monkeypatch.setattr("detector.notify.requests.post", fake_post)
    assert send_alert("discord", "", "hello") is False
    assert not called


def test_successful_delivery(monkeypatch) -> None:
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append((url, json))
        return _FakeResponse(200)

    monkeypatch.setattr("detector.notify.requests.post", fake_post)
    assert send_alert("discord", "https://discord.example/hook", "hi") is True
    assert calls == [("https://discord.example/hook", {"content": "hi"})]


def test_http_error_returns_false(monkeypatch) -> None:
    monkeypatch.setattr("detector.notify.requests.post", lambda *a, **k: _FakeResponse(500))
    assert send_alert("discord", "https://discord.example/hook", "hi") is False


def test_network_error_returns_false(monkeypatch) -> None:
    import requests

    def boom(*a, **k):
        raise requests.ConnectionError("down")

    monkeypatch.setattr("detector.notify.requests.post", boom)
    assert send_alert("slack", "https://slack.example/hook", "hi") is False
