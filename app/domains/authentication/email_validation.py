import dns.exception
from disposable_email_domains import blocklist
from email_validator import EmailNotValidError, validate_email
from fastapi import HTTPException


def validate_registration_email(email: str) -> str:
    domain = email.rsplit("@", maxsplit=1)[-1].casefold()
    domain_parts = domain.split(".")
    if any(
        ".".join(domain_parts[index:]) in blocklist
        for index in range(len(domain_parts))
    ):
        raise HTTPException(
            status_code=422,
            detail="Disposable email addresses are not accepted",
        )

    try:
        validated = validate_email(email, check_deliverability=True)
    except EmailNotValidError as exc:
        raise HTTPException(
            status_code=422,
            detail="Email address is invalid or its domain cannot receive email",
        ) from exc
    except (dns.exception.DNSException, TimeoutError, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Email domain verification is temporarily unavailable",
        ) from exc

    return validated.normalized.casefold()
