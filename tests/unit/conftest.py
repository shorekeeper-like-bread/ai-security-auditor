import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


@pytest.fixture(autouse=True)
def home(tmp_path_factory, monkeypatch):
    """Mỗi bài kiểm dùng thư mục dữ liệu riêng, không đụng dữ liệu thật của người dùng."""
    monkeypatch.setenv("AISEC_HOME", str(tmp_path_factory.mktemp("aisec")))


@pytest.fixture
def audit(tmp_path):
    from auditor.index.project import load
    from auditor.scan.engine import analyze
    from auditor.verify.static import judge

    def run(files: dict[str, str]):
        for rel, text in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        project = load(str(tmp_path))
        assert [(f.rel, f.reason) for f in project.files.values() if f.lang and f.status != "parsed"] == []
        engine = analyze(project)
        assert engine.errors == []
        return judge(engine)
    return run
