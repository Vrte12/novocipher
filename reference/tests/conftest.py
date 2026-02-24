"""
Pytest configuration and shared fixtures.
"""

import os
import sys
import pytest

# Ensure the src directory is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture
def random_key_128() -> bytes:
    """Generate a random 128-bit key."""
    return os.urandom(16)


@pytest.fixture
def random_key_256() -> bytes:
    """Generate a random 256-bit key."""
    return os.urandom(32)


@pytest.fixture
def random_block() -> bytes:
    """Generate a random 128-bit block."""
    return os.urandom(16)


@pytest.fixture
def expanded_key():
    """Pre-expanded key fixture (saves time in tests)."""
    from novocipher import expand_key
    return expand_key(os.urandom(16))
