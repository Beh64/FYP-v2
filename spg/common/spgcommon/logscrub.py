"""Log scrubbing: card numbers, tokens, API secrets and one-time links are replaced before a log line is written.
install() wraps the log record factory, so it covers our own logs and uvicorn's access log in every service."""
import logging, re

_PAN = re.compile(r"(?<![\w])(?:\d[ -]?){13,19}(?![\w])")
_RULES = [
    (re.compile(r"\btok_[A-Za-z0-9_-]{8,}"), "tok_[hidden]"),
    (re.compile(r"\b(sk|pk)_(test|live)_[A-Za-z0-9_-]{6,}"), r"\1_\2_[hidden]"),
    (re.compile(r"\bwhsec_[A-Za-z0-9_-]{6,}"), "whsec_[hidden]"),
    (re.compile(r"(/bank/qr/|/api/qr/)[A-Za-z0-9_-]+"), r"\1[hidden]"),
    (re.compile(r"([?&](?:t|token)=)[^&\s\"']+"), r"\1[hidden]"),
    (re.compile(r"(SPG-Signature[\"':= ]+)[^\s\"',]+", re.I), r"\1[hidden]"),
]


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def scrub(text: str) -> str:
    def pan(m):
        digits = re.sub(r"\D", "", m.group(0))
        return "[card number hidden]" if 13 <= len(digits) <= 19 and _luhn(digits) else m.group(0)
    text = _PAN.sub(pan, text)
    for rx, repl in _RULES:
        text = rx.sub(repl, text)
    return text


_installed = False


def install():
    global _installed
    if _installed:
        return
    _installed = True
    old = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        rec = old(*args, **kwargs)
        try:
            rec.msg, rec.args = scrub(rec.getMessage()), ()
        except Exception:
            pass
        return rec
    logging.setLogRecordFactory(factory)
