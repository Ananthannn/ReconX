import pytest

from config.settings import SAMPLE_DATASET
from modules import database_manager as db
from modules.detection_engine import detect_all
from modules.investigation_manager import InvestigationResult
from modules.log_processor import load_logs
from tests.test_investigation_manager import ADVICE, RISK, THREAT


def save_one():
    alerts = detect_all(load_logs(SAMPLE_DATASET))
    return db.save_investigation(55, alerts, InvestigationResult(THREAT, RISK, ADVICE)), alerts


def test_empty_history():
    assert db.list_investigations() == []


def test_save_and_read_back():
    new_id, alerts = save_one()
    saved = db.get_investigation(new_id)
    assert saved["logs_analyzed"] == 55
    assert len(saved["alerts"]) == len(alerts)
    assert saved["alerts"][0]["evidence"]  # evidence survives storage
    assert saved["risk"]["risk_level"] == "High"
    assert saved["advice"]["recommendations"] == ["Reset bob's password"]
    assert saved["created_at"]


def test_list_is_newest_first():
    first, _ = save_one()
    second, _ = save_one()
    assert [i["id"] for i in db.list_investigations()] == [second, first]


def test_missing_id_returns_none():
    assert db.get_investigation(999) is None


def test_unusable_database_path_raises_friendly_error(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(db.DatabaseError):
        db.list_investigations(path=blocker / "sub" / "x.db")  # parent is a file, cannot be created
