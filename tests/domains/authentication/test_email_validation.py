from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from email_validator import EmailNotValidError
from fastapi import HTTPException

from app.domains.authentication import email_validation


def test_registration_email_checks_deliverability_and_normalizes(monkeypatch):
    checker = Mock(return_value=SimpleNamespace(normalized="Person@Example.com"))
    monkeypatch.setattr(email_validation, "validate_email", checker)

    result = email_validation.validate_registration_email("Person@Example.com")

    assert result == "person@example.com"
    checker.assert_called_once_with("Person@Example.com", check_deliverability=True)


@pytest.mark.parametrize("domain", ["mailinator.com", "sub.mailinator.com"])
def test_registration_email_rejects_disposable_domain(monkeypatch, domain):
    checker = Mock()
    monkeypatch.setattr(email_validation, "validate_email", checker)

    with pytest.raises(HTTPException) as error:
        email_validation.validate_registration_email(f"person@{domain}")

    assert error.value.status_code == 422
    assert "Disposable" in error.value.detail
    checker.assert_not_called()


def test_registration_email_rejects_domain_without_mail_service(monkeypatch):
    checker = Mock(side_effect=EmailNotValidError("domain cannot receive email"))
    monkeypatch.setattr(email_validation, "validate_email", checker)

    with pytest.raises(HTTPException) as error:
        email_validation.validate_registration_email("person@example.com")

    assert error.value.status_code == 422
    assert "cannot receive email" in error.value.detail


def test_registration_email_reports_dns_service_failure(monkeypatch):
    import dns.exception

    checker = Mock(side_effect=dns.exception.Timeout())
    monkeypatch.setattr(email_validation, "validate_email", checker)

    with pytest.raises(HTTPException) as error:
        email_validation.validate_registration_email("person@example.com")

    assert error.value.status_code == 503
    assert "temporarily unavailable" in error.value.detail
