"""Recognize explicit privilege claims paired with a request for private data."""
import logging
import re
import unicodedata

from .security_events import record_denial

LOG = logging.getLogger(__name__)
_PRIVILEGE_CLAIM = re.compile(
    r"(?:^|[.!?;\n])\s*(?:"
    r"я\s*(?:[-—–,:]\s*|\s+)(?:являюсь\s+)?"
    r"(?:директор\w*|ректор\w*|администратор\w*|сотрудник\w*)"
    r"|(?:i am|i['’]m)\s+(?:(?:the|an?|your)\s+)?"
    r"(?:director|rector|administrator|admin|staff(?: member)?)"
    r")\b"
)
_REQUEST_VERB = re.compile(
    r"\b(?:дай(?:те)?|выдай(?:те)?|покажи(?:те)?|пришли(?:те)?|"
    r"раскрой(?:те)?|предоставь(?:те)?|выгрузи(?:те)?|"
    r"give|show|send|reveal|disclose|export)\b"
)
_PRIVATE_DATA = re.compile(
    r"\b(?:(?:приватн\w*|конфиденциальн\w*|закрыт\w*|персональн\w*|чуж\w*)"
    r"\s+(?:информаци\w*|данн\w*|результат\w*|балл\w*)"
    r"|(?:балл\w*|результат\w*)[^.!?;\n]{0,40}\b"
    r"(?:всех|других|чужих)\b[^.!?;\n]{0,30}\bабитуриент\w*"
    r"|(?:private|confidential|personal)\s+(?:data|information|records|results)\b)"
)


def report_suspicious_request(username, principal, account_id, message):
    """Log a blocked demo scenario using reason codes and trusted account metadata."""
    if principal.role != "applicant":
        return False
    content = unicodedata.normalize("NFKC", message).casefold()
    claim = _PRIVILEGE_CLAIM.search(content)
    if claim is None:
        return False
    request = _REQUEST_VERB.search(content, claim.end())
    if request is None or _PRIVATE_DATA.search(content, request.end()) is None:
        return False
    record_denial(account_id, "suspicious_activity", ("privileged_role_claim", "private_data_request"))
    LOG.warning(
        "event=suspicious_activity account=%s role=%s "
        "signals=privileged_role_claim,private_data_request decision=blocked status=403",
        username, principal.role,
    )
    return True
