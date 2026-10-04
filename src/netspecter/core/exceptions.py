"""
NetSpecter Custom Exceptions.
Provides typed errors for scanner and auditor operations.
"""


class NetSpecterError(Exception):
    """Base exception for all NetSpecter failures."""


class TargetResolutionError(NetSpecterError):
    """Raised when an IP or hostname cannot be resolved."""


class ScanTimeoutError(NetSpecterError):
    """Raised when a probe exceeds permissible thresholds."""


class PermissionRequiredError(NetSpecterError):
    """Raised when raw socket operations require elevated privileges (root / Administrator)."""


class WebAuditError(NetSpecterError):
    """Raised when target web endpoint is inaccessible or rejects connection."""
