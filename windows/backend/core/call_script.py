"""Call-script analyzer: scores the words of a phone call for scam signals."""
from __future__ import annotations

from backend.core import patterns
from backend.core.base import Analyzer, Rule
from backend.core.report import RiskReport
from backend.exceptions import InvalidInputError

MAX_CALL_SCRIPT_LENGTH = 5000

_INVALID_CALL_SCRIPT = "Enter a call script up to 5000 characters."


def _asks_for_otp(text: str) -> bool:
    return bool(patterns.CALL_OTP_RE.search(text))


def _threatens_block(text: str) -> bool:
    # A block phrase counts only together with something that can be blocked.
    return bool(
        patterns.CALL_BLOCK_RE.search(text) and patterns.CALL_BLOCK_TARGET_RE.search(text)
    )


def _claims_authority(text: str) -> bool:
    return bool(patterns.CALL_AUTHORITY_RE.search(text))


def _demands_payment(text: str) -> bool:
    return bool(patterns.CALL_PAYMENT_RE.search(text))


def _requests_remote_access(text: str) -> bool:
    return bool(patterns.REMOTE_ACCESS_RE.search(text))


_RULES: tuple[Rule, ...] = (
    Rule(40, "The caller may be asking you to read out an OTP or code.", _asks_for_otp),
    Rule(30, "The caller may be threatening to block your account, SIM or CNIC.",
         _threatens_block),
    Rule(25, "The caller may be pretending to be from an authority or bank.",
         _claims_authority),
    Rule(20, "The caller may be demanding a payment or fee.", _demands_payment),
    Rule(20, "The caller may be asking you to install a remote-access app.",
         _requests_remote_access),
)


class CallScriptAnalyzer(Analyzer):
    """Scores a call script with additive rules, capped at 100."""

    def _validate(self, data: object) -> None:
        if not isinstance(data, str):
            raise InvalidInputError(_INVALID_CALL_SCRIPT)
        if not data.strip() or len(data) > MAX_CALL_SCRIPT_LENGTH:
            raise InvalidInputError(_INVALID_CALL_SCRIPT)

    def analyze(self, data: str) -> RiskReport:
        """Validate and score a call script."""
        self._validate(data)
        return self._run_rules(data, _RULES)
