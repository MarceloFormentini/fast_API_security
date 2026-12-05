import logging
import smtplib
from contextlib import contextmanager
from email.message import EmailMessage
from typing import Generator

from app.core.config import settings

logger = logging.getLogger(__name__)


class EmailDeliveryError(Exception):
    pass


class SMTPEmailNotifier:
    @contextmanager
    def _smtp_connection(self) -> Generator[smtplib.SMTP, None, None]:
        if not settings.SMTP_HOST or not settings.SMTP_FROM_EMAIL:
            raise EmailDeliveryError("SMTP_HOST and SMTP_FROM_EMAIL must be configured")

        try:
            smtp_class = smtplib.SMTP_SSL if settings.SMTP_USE_SSL else smtplib.SMTP
            with smtp_class(
                settings.SMTP_HOST,
                settings.SMTP_PORT,
                timeout=settings.SMTP_TIMEOUT_SECONDS,
            ) as smtp:
                if settings.SMTP_STARTTLS:
                    smtp.starttls()
                if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                    smtp.login(
                        settings.SMTP_USERNAME,
                        settings.SMTP_PASSWORD.get_secret_value(),
                    )
                yield smtp
        except (OSError, smtplib.SMTPException) as exc:
            logger.exception("SMTP email delivery failed")
            raise EmailDeliveryError("SMTP email delivery failed") from exc

    def check_connection(self) -> None:
        with self._smtp_connection():
            return

    def send(self, recipient: str, subject: str, body: str) -> None:
        sender = settings.SMTP_FROM_EMAIL
        if not sender:
            raise EmailDeliveryError("SMTP_HOST and SMTP_FROM_EMAIL must be configured")
        with self._smtp_connection() as smtp:
            message = EmailMessage()
            message["From"] = sender
            message["To"] = recipient
            message["Subject"] = subject
            message.set_content(body)
            smtp.send_message(message)

    def send_email_verification(self, recipient: str, token: str) -> None:
        self.send(
            recipient,
            "Confirme seu endereço de e-mail",
            (
                "Para confirmar seu e-mail, abra o link abaixo. "
                "O link é de uso único e expira em "
                f"{settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS} horas.\n\n"
                f"{settings.EMAIL_VERIFICATION_URL}?token={token}\n"
            ),
        )

    def send_password_reset(self, recipient: str, token: str) -> None:
        self.send(
            recipient,
            "Recuperação de senha",
            (
                "Use o token abaixo em POST /password/reset/confirm, "
                "junto com sua nova senha. O token é de uso único e expira "
                f"em {settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES} minutos.\n\n"
                f"{token}\n"
            ),
        )
