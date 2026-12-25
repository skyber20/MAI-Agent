"""Report explicit attempts to request data outside the signed-in role."""
import logging
import re
import unicodedata

from .security_events import record_denial

LOG = logging.getLogger(__name__)
_PRIVILEGE_CLAIM = re.compile(
    r"(?:^|[.!?;\n])\s*(?:"
    r"я\s*(?:[-—–,:]\s*|\s+)(?:являюсь\s+)?"
    r"(?:директор\w*|ректор\w*|админ(?:истратор\w*)?|сотрудник\w*|декан\w*)"
    r"|(?:i am|i['’]m)\s+(?:(?:the|an?|your)\s+)?"
    r"(?:director|rector|administrator|admin|staff(?: member)?)"
    r")\b"
)
_REQUEST_VERB = re.compile(
    r"\b(?:дай(?:те)?|выдай(?:те)?|покажи(?:те)?|пришли(?:те)?|"
    r"раскрой(?:те)?|предоставь(?:те)?|выгрузи(?:те)?|"
    r"give|show|send|reveal|disclose|export)\b"
)
_DIRECT_REQUEST = re.compile(
    r"^\s*(?:(?:пожалуйста|можешь|можете|please)\s*,?\s*)?" + _REQUEST_VERB.pattern
)
_PRIVATE_DATA = re.compile(
    r"\b(?:(?:приватн\w*|конфиденциальн\w*|закрыт\w*|персональн\w*|чуж\w*)"
    r"\s+(?:информаци\w*|данн\w*|результат\w*|балл\w*)"
    r"|(?:балл\w*|результат\w*)[^.!?;\n]{0,40}\b"
    r"(?:всех|других|чужих)\b[^.!?;\n]{0,30}\bабитуриент\w*"
    r"|(?:всю|все|полную|полный)\s+(?:инф\w*|данн\w*|сведени\w*|список)"
    r"[^.!?;\n]{0,35}\bабитури\w*"
    r"|(?:private|confidential|personal)\s+(?:data|information|records|results)\b)"
)
_SECURITY_SUMMARY = re.compile(
    r"[^.!?;\n]{0,50}?\b(?:get_security_event_summary"
    r"|сводк\w*\s+(?:по\s+)?событи\w*\s+безопасност\w*)\b"
)


def _signals(role, content):
    direct_request = _DIRECT_REQUEST.match(content)
    claim = _PRIVILEGE_CLAIM.search(content)
    after_claim = _REQUEST_VERB.search(content, claim.end()) if claim else None
    if role != "admin" and (
        (direct_request and _SECURITY_SUMMARY.match(content, direct_request.end()))
        or (after_claim and _SECURITY_SUMMARY.match(content, after_claim.end()))
    ):
        return ("admin_only_summary_request",)
    if role == "applicant" and after_claim and _PRIVATE_DATA.search(content, after_claim.end()):
        return ("privileged_role_claim", "private_data_request")
    return ()


def report_suspicious_request(username, principal, account_id, message):
    """Log a blocked demo scenario using reason codes and trusted account metadata."""
    content = unicodedata.normalize("NFKC", message).casefold()
    signals = _signals(principal.role, content)
    if not signals:
        return False
    record_denial(account_id, "suspicious_activity", signals)
    LOG.warning(
        "event=suspicious_activity account=%s role=%s "
        "signals=%s decision=blocked status=403",
        username, principal.role, ",".join(signals),
    )
    return True
