"""Risk report value object returned by every analyzer."""

from __future__ import annotations

MIN_SCORE = 0
MAX_SCORE = 100
SAFE_MAX = 29
SUSPICIOUS_MAX = 69


def level_for(score: int) -> str:
    """Return the level name for a score already within 0-100."""
    if score <= SAFE_MAX:
        return "Safe"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "Dangerous"


def _clean_checks(checks):
    """Return a tuple of (name, status) string pairs, or None when unset/invalid."""
    if checks is None:
        return None
    try:
        return tuple((str(n), str(st)) for n, st in checks)
    except (TypeError, ValueError):
        return None


def _signal_dict(signal) -> dict:
    """JSON-safe form of one signal factor (title, points, detail)."""
    return {"title": str(getattr(signal, "title", "")),
            "points": int(getattr(signal, "points", 0) or 0),
            "detail": str(getattr(signal, "detail", ""))}


class RiskReport:
    """Clamped score, derived level, and plain-English reasons for one scan."""

    def __init__(
        self,
        score: int,
        reasons: list[str] | None = None,
        mode: str | None = None,
        impacts: list[int | None] | None = None,
        checks=None,
    ) -> None:
        # Hybrid-engine extras; set only through with_signals().
        self._signals = None
        self._scan_ms = None
        self._engine_mode = None
        self._offline_reason = None
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise TypeError("score must be a number")
        self._score = max(MIN_SCORE, min(MAX_SCORE, int(round(score))))
        self._level = level_for(self._score)
        self._reasons = list(reasons) if reasons else []
        self._mode = mode
        if impacts is not None and len(impacts) == len(self._reasons):
            self._impacts: list[int | None] | None = list(impacts)
        else:
            self._impacts = None
        self._checks = _clean_checks(checks)

    @property
    def checks(self) -> tuple[tuple[str, str], ...] | None:
        """Online check statuses as (name, status) pairs, or None when unset."""
        return self._checks

    def with_checks(self, checks) -> "RiskReport":
        """Return a copy with the online check statuses set."""
        return self._carry(
            RiskReport(self._score, self._reasons, self._mode, self._impacts, checks)
        )

    def _carry(self, other: "RiskReport") -> "RiskReport":
        """Copy the hybrid-engine extras onto a freshly built report."""
        other._signals = self._signals
        other._scan_ms = self._scan_ms
        other._engine_mode = self._engine_mode
        other._offline_reason = self._offline_reason
        return other

    def with_signals(
        self,
        signals,
        scan_ms: float,
        engine_mode: str,
        offline_reason: str | None = None,
    ) -> "RiskReport":
        """Return a copy with the hybrid-engine signals, latency and mode set.

        ``offline_reason`` is display-only and never appears in ``to_dict()``.
        """
        copy = RiskReport(
            self._score, self._reasons, self._mode, self._impacts, self._checks
        )
        copy._signals = tuple(signals)
        copy._scan_ms = scan_ms
        copy._engine_mode = engine_mode
        copy._offline_reason = offline_reason
        return copy

    @property
    def offline_reason(self) -> str | None:
        """Why the engine ran offline (e.g. "gsb_unreachable"), or None."""
        return self._offline_reason

    @property
    def signals(self):
        """Signal factors set by with_signals(), or None."""
        return self._signals

    @property
    def scan_ms(self) -> float | None:
        """Scan latency in ms set by with_signals(), or None."""
        return self._scan_ms

    @property
    def engine_mode(self) -> str | None:
        """Engine mode set by with_signals(), or None."""
        return self._engine_mode

    @property
    def mode(self) -> str | None:
        """Verification mode, or None when not set."""
        return self._mode

    @property
    def impacts(self) -> list[int | None]:
        """Point impacts parallel to reasons; None where unknown or unset."""
        if self._impacts is None:
            return [None] * len(self._reasons)
        return list(self._impacts)

    def with_mode(self, mode: str) -> "RiskReport":
        """Return a copy with the mode set."""
        return self._carry(
            RiskReport(self._score, self._reasons, mode, self._impacts, self._checks)
        )

    def with_extra(
        self, points: int, reasons: list[str], impacts: list[int | None]
    ) -> "RiskReport":
        """Return a copy with points added, reasons appended and the mode kept."""
        extra = list(reasons)
        new_reasons = self._reasons + extra
        if self._impacts is None and len(extra) == 0:
            new_impacts = None
        elif len(impacts) != len(extra):
            new_impacts = None
        else:
            new_impacts = self.impacts + list(impacts)
        return self._carry(
            RiskReport(
                self._score + points,
                new_reasons,
                self._mode,
                new_impacts,
                self._checks,
            )
        )

    @property
    def score(self) -> int:
        """Score clamped to 0-100."""
        return self._score

    @property
    def level(self) -> str:
        """One of "Safe", "Suspicious", "Dangerous"."""
        return self._level

    @property
    def reasons(self) -> list[str]:
        """A copy of the reasons list."""
        return list(self._reasons)

    def to_dict(self) -> dict:
        """Return {"score", "level", "reasons"}; adds "mode"/"impacts" only if set."""
        data = {"score": self._score, "level": self._level, "reasons": self.reasons}
        if self._mode is not None:
            data["mode"] = self._mode
        if self._impacts is not None:
            data["impacts"] = list(self._impacts)
        if self._checks is not None:
            data["checks"] = [list(pair) for pair in self._checks]
        if self._signals is not None:
            data["signals"] = [_signal_dict(s) for s in self._signals]
            data["scan_ms"] = self._scan_ms
            data["engine_mode"] = self._engine_mode
        return data
