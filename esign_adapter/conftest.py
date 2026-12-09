"""pytest bootstrap: let ``python -m pytest`` run from the repository root."""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("ESIGN_PROVIDER", "mock")
os.environ.setdefault("ESIGN_CALLBACK_SECRET", "test-callback-secret")
