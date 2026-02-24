"""NovoCipher exception classes."""


class NovoCipherError(Exception):
    """Base exception for NovoCipher."""
    pass


class InvalidKeyError(NovoCipherError):
    """Raised when key is invalid."""
    pass


class InvalidPaddingError(NovoCipherError):
    """Raised when padding is invalid."""
    pass


class InvalidBlockSizeError(NovoCipherError):
    """Raised when block size is incorrect."""
    pass
