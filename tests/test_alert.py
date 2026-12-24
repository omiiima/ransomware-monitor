import alert


class FakeSMTP:
    """Fake mail server: records messages instead of sending them."""

    messages = []

    def __init__(self, server, port, timeout=None):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def starttls(self, context=None):
        assert context is not None
        assert context.check_hostname

    def login(self, user, password):
        pass

    def send_message(self, message):
        self.messages.append(message)


def test_send_alert_email_returns_true_when_sent(monkeypatch):
    monkeypatch.setattr(FakeSMTP, "messages", [])
    monkeypatch.setattr(alert.smtplib, "SMTP", FakeSMTP)
    assert alert.send_alert_email("Subject", "Body", "me@example.com") is True
    assert [m["Subject"] for m in FakeSMTP.messages] == ["Subject"]


def test_send_alert_email_returns_false_when_server_is_down(monkeypatch):
    def broken_smtp(server, port, timeout=None):
        raise OSError("server down")

    monkeypatch.setattr(alert.smtplib, "SMTP", broken_smtp)
    assert alert.send_alert_email("Subject", "Body", "me@example.com") is False
