import pandas as pd
import pytest

from reconx.config import SAMPLE_DATASET
from reconx.log_processor import LogError, load_csv, load_logs, normalize_logs, validate_logs

HEADER = "timestamp,username,source_ip,event_type,status,device\n"


def write_csv(tmp_path, text):
    path = tmp_path / "logs.csv"
    path.write_text(text)
    return path


def test_sample_dataset_loads():
    df = load_logs(SAMPLE_DATASET)
    assert len(df) == 55
    assert pd.api.types.is_datetime64_any_dtype(df["timestamp"])


def test_load_csv_missing_file(tmp_path):
    with pytest.raises(LogError, match="not found"):
        load_csv(tmp_path / "nope.csv")


def test_load_csv_zero_byte_file(tmp_path):
    with pytest.raises(LogError, match="empty"):
        load_csv(write_csv(tmp_path, ""))


def test_header_only_is_empty_dataset(tmp_path):
    with pytest.raises(LogError, match="no log rows"):
        load_logs(write_csv(tmp_path, HEADER))


def test_missing_columns(tmp_path):
    with pytest.raises(LogError, match="device"):
        load_logs(write_csv(tmp_path, "timestamp,username,source_ip,event_type,status\n2025-01-01 00:00:00,a,1.1.1.1,login,failed\n"))


def test_bad_timestamp(tmp_path):
    with pytest.raises(LogError, match="Invalid timestamps"):
        load_logs(write_csv(tmp_path, HEADER + "not-a-date,a,1.1.1.1,login,failed,pc\n"))


def test_empty_field_rejected(tmp_path):
    with pytest.raises(LogError, match="empty values"):
        load_logs(write_csv(tmp_path, HEADER + "2025-01-01 00:00:00,,1.1.1.1,login,failed,pc\n"))


def test_normalization_cleans_and_sorts():
    raw = pd.DataFrame(
        {
            "timestamp": ["2025-01-01 10:00:00", "2025-01-01 09:00:00"],
            "username": [" Alice ", "BOB"],
            "source_ip": ["1.1.1.1", "2.2.2.2"],
            "event_type": ["LOGIN", "Login"],
            "status": ["FAILED", "Success"],
            "device": ["pc", "pc"],
        }
    )
    validate_logs(raw)
    clean = normalize_logs(raw)
    assert list(clean["username"]) == ["bob", "alice"]  # sorted by time, trimmed, lowercase
    assert list(clean["status"]) == ["success", "failed"]
