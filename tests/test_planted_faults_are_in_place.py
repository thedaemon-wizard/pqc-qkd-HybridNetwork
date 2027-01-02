"""tools/planted-faults/plant.py puts faults into the code once a week (VERIFICATION_CHECKLIST.md, row 5.5); a change that moves such a line is told here."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("plant", ROOT / "tools/planted-faults/plant.py")
plant = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plant)


def test_every_fault_has_its_line_and_its_tests():
    assert plant.misplaced() == []
    for x in plant.FAULTS:
        what, *files = x["tests"]
        assert what in ("vitest", "pytest") and files and x["find"] != x["put"], x
        for f in files:
            assert (ROOT / ("services/webui-frontend" if what == "vitest" else ".") / f).is_file(), f"{x['file']} names the test {f}, which is not there"


def test_a_line_that_moved_is_told(monkeypatch):
    monkeypatch.setattr(plant, "FAULTS", [plant.FAULTS[0] | {"find": "a line that no file has"}])
    assert len(plant.misplaced()) == 1
