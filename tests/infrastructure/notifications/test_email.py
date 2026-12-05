import smtplib
from email.message import EmailMessage
from unittest.mock import MagicMock

import pytest
from pydantic import SecretStr

from app.core.config import settings
from app.infrastructure.notifications.email import EmailDeliveryError, SMTPEmailNotifier


def _configure_smtp(monkeypatch):
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(settings, "SMTP_PORT", 587)
    monkeypatch.setattr(settings, "SMTP_USERNAME", "mailer")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", SecretStr("smtp-secret"))
    monkeypatch.setattr(settings, "SMTP_FROM_EMAIL", "security@example.com")
    monkeypatch.setattr(settings, "SMTP_STARTTLS", True)
    monkeypatch.setattr(settings, "SMTP_TIMEOUT_SECONDS", 10)


def test_smtp_notifier_sends_message_over_starttls(monkeypatch):
    _configure_smtp(monkeypatch)
    smtp = MagicMock()
    smtp_factory = MagicMock()
    smtp_factory.return_value.__enter__.return_value = smtp
    monkeypatch.setattr("app.infrastructure.notifications.email.smtplib.SMTP", smtp_factory)

    SMTPEmailNotifier().send("person@example.com", "Subject", "Body")

    smtp_factory.assert_called_once_with("smtp.example.com", 587, timeout=10)
    smtp.starttls.assert_called_once_with()
    smtp.login.assert_called_once_with("mailer", settings.SMTP_PASSWORD.get_secret_value())
    message = smtp.send_message.call_args.args[0]
    assert isinstance(message, EmailMessage)
    assert message["From"] == "security@example.com"
    assert message["To"] == "person@example.com"
    assert message["Subject"] == "Subject"
    assert message.get_content() == "Body\n"


def test_smtp_notifier_supports_implicit_tls(monkeypatch):
    _configure_smtp(monkeypatch)
    monkeypatch.setattr(settings, "SMTP_PORT", 465)
    monkeypatch.setattr(settings, "SMTP_USE_SSL", True)
    monkeypatch.setattr(settings, "SMTP_STARTTLS", False)
    smtp = MagicMock()
    smtp_factory = MagicMock()
    smtp_factory.return_value.__enter__.return_value = smtp
    monkeypatch.setattr(
        "app.infrastructure.notifications.email.smtplib.SMTP_SSL",
        smtp_factory,
    )

    SMTPEmailNotifier().send("person@example.com", "Subject", "Body")

    smtp_factory.assert_called_once_with("smtp.example.com", 465, timeout=10)
    smtp.starttls.assert_not_called()
    smtp.send_message.assert_called_once()


def test_smtp_notifier_requires_host_and_from_address(monkeypatch):
    monkeypatch.setattr(settings, "SMTP_HOST", None)
    monkeypatch.setattr(settings, "SMTP_FROM_EMAIL", None)

    with pytest.raises(EmailDeliveryError, match="must be configured"):
        SMTPEmailNotifier().send("person@example.com", "Subject", "Body")


def test_smtp_notifier_surfaces_delivery_errors(monkeypatch):
    _configure_smtp(monkeypatch)
    smtp = MagicMock()
    smtp.return_value.__enter__.return_value = MagicMock()
    smtp.return_value.__enter__.return_value.send_message.side_effect = (
        smtplib.SMTPException("delivery failed")
    )
    monkeypatch.setattr("app.infrastructure.notifications.email.smtplib.SMTP", smtp)

    with pytest.raises(EmailDeliveryError, match="delivery failed"):
        SMTPEmailNotifier().send("person@example.com", "Subject", "Body")


def test_mail_templates_include_required_tokens(monkeypatch):
    notifier = SMTPEmailNotifier()
    send = MagicMock()
    monkeypatch.setattr(notifier, "send", send)

    notifier.send_email_verification("person@example.com", "verify-token")
    notifier.send_password_reset("person@example.com", "reset-token")

    assert send.call_args_list[0].args[1] == "Confirme seu endereço de e-mail"
    assert "verify-token" in send.call_args_list[0].args[2]
    assert settings.EMAIL_VERIFICATION_URL in send.call_args_list[0].args[2]
    assert send.call_args_list[1].args[1] == "Recuperação de senha"
    assert "POST /password/reset/confirm" in send.call_args_list[1].args[2]
    assert "reset-token" in send.call_args_list[1].args[2]
