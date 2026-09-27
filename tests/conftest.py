import os
import sys

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
CONFIGS_DIR = os.path.join(REPO_ROOT, "configs")

# backend/main.py does `from audit import ...` (non-package style import),
# so backend/ must be on sys.path for the app to import at all.
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)


@pytest.fixture(scope="session")
def client():
    from main import app  # noqa: E402  (import deferred until sys.path is set)
    return TestClient(app)


def config_path(*parts):
    """Absolute path to a file under the repo's existing /configs sample dir."""
    return os.path.join(CONFIGS_DIR, *parts)


def read_config_bytes(*parts):
    with open(config_path(*parts), "rb") as f:
        return f.read()
