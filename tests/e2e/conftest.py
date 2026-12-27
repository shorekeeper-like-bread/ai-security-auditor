import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    from tests.e2e.client import Server
    s = Server(tmp_path_factory.mktemp("aisec"))
    yield s
    s.stop()
