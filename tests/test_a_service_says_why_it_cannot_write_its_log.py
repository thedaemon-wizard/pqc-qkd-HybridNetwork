"""The KMEs and the backend are not root. On a volume from the time when they were, they stop and name the document that says what to do."""
import importlib.util
import logging
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(params=["bb84-kme", "webui-backend"])
def configure(request, tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("logging_setup", ROOT / "services" / request.param / "app/logging_setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    before = logging.getLogger().handlers[:]
    yield module.configure
    for h in logging.getLogger().handlers:
        if h not in before:
            h.close()
    logging.getLogger().handlers[:] = before


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write everywhere")
@pytest.mark.parametrize("closed", ["the folder", "the file"])
def test_it_stops_and_names_the_document(configure, tmp_path, closed):
    if closed == "the file":
        (tmp_path / "alice.log").write_text("from before\n")
        (tmp_path / "alice.log").chmod(0o444)
    else:
        tmp_path.chmod(0o555)
    try:
        with pytest.raises(SystemExit, match=r'alice\.log cannot be written.*docs/BUILD\.md, "Volumes from before"'):
            configure("alice")
    finally:
        tmp_path.chmod(0o755)
    assert "### Volumes from before" in (ROOT / "docs/BUILD.md").read_text(encoding="utf-8")


def test_it_writes_where_it_may(configure, tmp_path):
    configure("alice").info("a line")
    assert "a line" in (tmp_path / "alice.log").read_text()
