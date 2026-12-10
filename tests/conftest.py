import pytest

from config import settings


@pytest.fixture(autouse=True)
def temp_database(tmp_path, monkeypatch):
    """Every test gets its own empty history database, never the real one."""
    monkeypatch.setattr(settings, "DATABASE_PATH", tmp_path / "test.db")
