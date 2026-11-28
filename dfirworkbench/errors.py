"""Exception hierarchy. Callers catch WorkbenchError for expected, user-facing failures."""


class WorkbenchError(Exception):
    """Base class for expected platform errors."""


class NotFoundError(WorkbenchError):
    """A referenced investigation, evidence item or file does not exist."""


class ValidationError(WorkbenchError):
    """Input failed validation (bad identifier, unsafe path, size limit, ...)."""


class ConflictError(WorkbenchError):
    """The operation conflicts with current state (e.g. closed investigation)."""


class EvidenceIntegrityError(WorkbenchError):
    """Evidence hash did not match the recorded value when a match was required."""
