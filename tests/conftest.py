import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pki import build  # noqa: E402


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    """Hiérarchie complète générée une fois pour toute la session de tests."""
    return build(tmp_path_factory.mktemp("out"))
