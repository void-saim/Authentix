"""Exception hierarchy for Authentix.

Every error carries a ``user_message``: short, generic text that is safe to
show in the GUI. It must never contain scanned input or file contents.
"""

from __future__ import annotations


class AuthentixError(Exception):
    """Base class for all Authentix errors."""

    default_message: str = "Something went wrong. Please try again."

    def __init__(self, user_message: str | None = None) -> None:
        self.user_message: str = (
            user_message if user_message is not None else self.default_message
        )
        super().__init__(self.user_message)


class InvalidInputError(AuthentixError):
    """Input is empty, too long, or of the wrong type."""

    default_message = "The input is empty, too long, or not valid."


class UnsupportedFileError(AuthentixError):
    """File is not a supported, real image or is too large."""

    default_message = "Unsupported file. Use a PNG or JPEG image up to 5 MB."


class AnalysisError(AuthentixError):
    """Analysis could not be completed."""

    default_message = "The analysis could not be completed."


class DatabaseError(AuthentixError):
    """A local database operation failed."""

    default_message = "The local database could not be accessed."


class UpdateError(AuthentixError):
    """Downloading or processing threat data failed."""

    default_message = "The threat data update failed."
