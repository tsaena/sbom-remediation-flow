class InvalidSbomError(ValueError):
    """The input is not a usable V0 CycloneDX JSON document."""


class VulnerabilitySourceError(RuntimeError):
    """The vulnerability source could not be queried."""
