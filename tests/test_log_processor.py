import pandas as pd
import pytest

from config.settings import SAMPLE_DATASET
from modules.log_processor import LogError, clean_original, load_table, to_csv_bytes, load_csv, load_logs, normalize_logs, validate_logs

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


def test_missing_timestamp_column(tmp_path):
    with pytest.raises(LogError, match="No timestamp column"):
        load_logs(write_csv(tmp_path, "username,status\nalice,failed\n"))


def test_no_status_or_message_is_rejected(tmp_path):
    with pytest.raises(LogError, match="successful from failed"):
        load_logs(write_csv(tmp_path, "timestamp,username\n2025-01-01 00:00:00,alice\n"))


def test_bad_timestamp(tmp_path):
    with pytest.raises(LogError, match="Invalid timestamps"):
        load_logs(write_csv(tmp_path, HEADER + "2025-01-01 00:00:00,a,1.1.1.1,login,failed,pc\nnot-a-date,a,1.1.1.1,login,failed,pc\n"))


def test_missing_optional_fields_get_defaults(tmp_path):
    df = load_logs(write_csv(tmp_path, "timestamp,status\n2025-01-01 00:00:00,Failed\n"))
    assert df.loc[0, "username"] == "unknown@unknown"  # no user and no IP
    assert df.loc[0, "status"] == "failed" and df.loc[0, "device"] == "unknown"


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


def test_other_column_names_and_status_words_are_recognized(tmp_path):
    csv = "EventTime,Account,ClientIP,Outcome\n2025-01-01 10:00:00,ALICE,1.2.3.4,Failure\n2025-01-01 10:01:00,alice,1.2.3.4,Success\n"
    df = load_logs(write_csv(tmp_path, csv))
    assert list(df["username"]) == ["alice", "alice"]
    assert list(df["status"]) == ["failed", "success"]
    assert list(df["source_ip"]) == ["1.2.3.4"] * 2


def test_manual_mapping_overrides_detection(tmp_path):
    path = write_csv(tmp_path, "when,who,res\n2025-01-01 10:00:00,bob,denied\n")
    mapping = {"timestamp": "when", "username": "who", "status": "res"}
    df = load_logs(path, mapping)
    assert df.loc[0, "username"] == "bob" and df.loc[0, "status"] == "failed"


SYSLOG_CSV = """LineId,Month,Date,Time,Level,Component,PID,Content
1,Jun,14,15:16:01,combo,sshd(pam_unix),1,authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4
2,Jun,14,15:16:05,combo,sshd(pam_unix),2,authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=host.example.net  user=root
3,Jun,14,15:17:00,combo,su(pam_unix),3,session opened for user cyrus by (uid=0)
4,Jun,14,15:18:00,combo,su(pam_unix),4,session closed for user cyrus
5,Jun,14,15:19:00,combo,ftpd,5,connection from 24.54.76.216 (host) at Thu Jun 14 15:19:00 2005
"""


def test_syslog_file_fields_extracted_from_message_text(tmp_path):
    df = load_logs(write_csv(tmp_path, SYSLOG_CSV))
    assert df.loc[0, "username"] == "unknown@218.188.2.4" and df.loc[0, "source_ip"] == "218.188.2.4"
    assert df.loc[1, "username"] == "root" and df.loc[1, "source_ip"] == "host.example.net"
    assert (df.loc[2, "username"], df.loc[2, "event_type"], df.loc[2, "status"]) == ("cyrus", "login", "success")
    assert df.loc[3, "event_type"] == "logout"
    assert df.loc[4, "event_type"] == "connection" and df.loc[4, "source_ip"] == "24.54.76.216"
    assert df["timestamp"].is_monotonic_increasing
    assert df.loc[0, "device"] == "sshd(pam_unix)"


def test_tsv_file_loads(tmp_path):
    path = tmp_path / "logs.tsv"
    path.write_text("timestamp\tuser\tresult\n2025-01-01 10:00:00\tbob\tFailed\n")
    df = load_logs(path)
    assert (df.loc[0, "username"], df.loc[0, "status"]) == ("bob", "failed")


def test_json_with_nested_records_loads(tmp_path):
    path = tmp_path / "logs.json"
    path.write_text('{"events": [{"time": "2025-01-01 10:00:00", "user": {"name": "amy"}, "outcome": "denied", "src_ip": "5.5.5.5"}]}')
    df = load_logs(path, {"timestamp": "time", "username": "user.name", "status": "outcome", "source_ip": "src_ip"})
    assert (df.loc[0, "username"], df.loc[0, "status"], df.loc[0, "source_ip"]) == ("amy", "failed", "5.5.5.5")


def test_json_lines_loads(tmp_path):
    path = tmp_path / "logs.jsonl"
    path.write_text('{"timestamp": "2025-01-01 10:00:00", "user": "a", "status": "success"}\n{"timestamp": "2025-01-01 10:00:05", "user": "a", "status": "failed"}\n')
    assert list(load_logs(path)["status"]) == ["success", "failed"]


def test_invalid_json_gives_friendly_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(LogError, match="not valid JSON"):
        load_logs(path)


def test_raw_syslog_text_file(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(
        "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 ruser= rhost=218.188.2.4 \n"
        "Jun 14 15:16:02 combo sshd(pam_unix)[19937]: check pass; user unknown\n"
        "this line is not syslog\n"
        "Jun 14 15:17:00 combo su(pam_unix)[5]: session opened for user cyrus by (uid=0)\n"
    )
    df = load_logs(path)
    assert len(df) == 3  # the junk line is skipped
    assert df.loc[0, "source_ip"] == "218.188.2.4" and df.loc[0, "status"] == "failed"
    assert df.loc[0, "device"] == "sshd(pam_unix)"
    assert (df.loc[2, "username"], df.loc[2, "status"]) == ("cyrus", "success")


def test_unstructured_text_still_loads_but_cannot_be_analyzed(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("hello\nworld\n")
    assert list(load_table(path)["Content"]) == ["hello", "world"]  # cleaned data is still available
    with pytest.raises(LogError, match="No timestamp column"):
        load_logs(path)


def test_binary_file_is_rejected(tmp_path):
    path = tmp_path / "blob.bin"
    path.write_bytes(b"\x00\x01\x02" * 100)
    with pytest.raises(LogError, match="binary"):
        load_table(path)


def test_android_logcat_lines_are_split_into_fields(tmp_path):
    path = tmp_path / "android.log"
    path.write_text(
        "03-17 16:13:38.811  1702  2395 D WindowManager: printFreezingDisplayLogsopening app\n"
        "03-17 16:13:38.819  1702  8671 W PowerManagerService: acquire lock=1, ws=null\n"
    )
    df = load_table(path)
    assert list(df.columns) == ["timestamp", "PID", "TID", "Level", "Component", "Content"]
    assert df.loc[0, "timestamp"] == "2000-03-17 16:13:38" and df.loc[1, "Level"] == "W"
    assert df.loc[0, "Component"] == "WindowManager"


def test_web_access_log_login_failures_are_detected(tmp_path):
    line = '203.0.113.7 - - [10/Oct/2025:13:55:%02d +0000] "POST /wp-login.php HTTP/1.1" 401 512 "-" "curl/8"\n'
    path = tmp_path / "access.log"
    path.write_text("".join(line % i for i in range(6)) + '198.51.100.2 - bob [10/Oct/2025:14:00:00 +0000] "GET /index.html HTTP/1.1" 200 99\n')
    clean = load_logs(path)
    from modules.detection_engine import detect_all

    assert (clean["status"] == "failed").sum() == 6 and clean.loc[0, "source_ip"] == "203.0.113.7"
    assert "repeated_failure_burst" in {a.rule for a in detect_all(clean)}  # a password-guessing run against /wp-login.php
    assert clean[clean["username"] == "bob"].iloc[0]["event_type"] == "request"  # ordinary page views are not logins
    assert clean["resource"].iloc[0] == "/wp-login.php"


def test_unknown_app_log_with_iso_timestamps_gets_a_time_column(tmp_path):
    path = tmp_path / "app.log"
    path.write_text(
        "2025-03-01T10:00:00Z ERROR login failed for user=bob from 5.5.5.5\n"
        "    at some.stack.Trace(File.java:12)\n"
        "2025-03-01 10:00:05,250 INFO login ok for user=bob from 5.5.5.5\n"
    )
    df = load_table(path)
    assert list(df["timestamp"]) == ["2025-03-01 10:00:00", "2025-03-01 10:00:00", "2025-03-01 10:00:05"]  # trace line inherits time
    assert df.loc[0, "Level"] == "ERROR"
    logs = load_logs(path)
    assert (logs.loc[0, "username"], logs.loc[0, "status"], logs.loc[0, "source_ip"]) == ("bob", "failed", "5.5.5.5")



def test_clean_original_keeps_shape_and_only_tidies():
    raw = pd.DataFrame(
        {
            "Weird Col": [" a ", "-", "N/A", None],
            "Content": ["x", " y ", "null", None],
            "Time": ["1", "2", "2", None],
        }
    )
    clean = clean_original(raw)
    assert list(clean.columns) == ["Weird Col", "Content", "Time"]  # original names and order kept
    assert len(clean) == 3  # the fully empty row is dropped
    assert clean.loc[0, "Weird Col"] == "a"  # trimmed
    assert pd.isna(clean.loc[1, "Weird Col"]) and pd.isna(clean.loc[2, "Content"])  # empty markers blanked
    assert clean.loc[2, "Time"] == "2"


def test_clean_original_keeps_duplicate_rows():
    raw = pd.DataFrame({"a": ["x", "x"], "b": ["y", "y"]})
    assert len(clean_original(raw)) == 2  # repeated identical log lines are real events


def test_cleaned_original_download_round_trips_without_losing_columns(tmp_path):
    import io

    raw = load_table(SAMPLE_DATASET)
    clean = clean_original(raw)
    again = pd.read_csv(io.BytesIO(to_csv_bytes(clean)), dtype=str)
    assert list(again.columns) == list(raw.columns)
    assert len(again) == len(raw)


def test_download_of_a_syslog_text_file_keeps_its_original_fields(tmp_path):
    path = tmp_path / "a.log"
    path.write_text("Jun 14 15:16:01 combo sshd[1]: authentication failure; rhost=1.2.3.4 \n")
    clean = clean_original(load_table(path))
    assert list(clean.columns) == ["Month", "Date", "Time", "LogHost", "Component", "PID", "Content"]
    assert clean.loc[0, "Content"].endswith("rhost=1.2.3.4")  # trailing space trimmed


def test_new_standard_columns_exist_and_categories_are_assigned(tmp_path):
    csv = (
        "timestamp,user,ip,component,path,level,message\n"
        "2025-01-01 10:00:00,amy,1.1.1.1,web,/home,INFO,page rendered\n"
        "2025-01-01 10:00:01,amy,1.1.1.1,web,/admin,WARN,access denied for amy\n"
        "2025-01-01 10:00:02,,,pay,,ERROR,service payments crashed (segfault)\n"
        "2025-01-01 10:00:03,,,pay,,INFO,service payments started\n"
    )
    path = tmp_path / "g.csv"
    path.write_text(csv)
    df = load_logs(path)
    assert list(df.columns) == ["timestamp", "username", "source_ip", "device", "resource", "event_type", "status", "category", "message"]
    assert list(df["category"]) == ["other", "denied", "crash", "start"]
    assert list(df["status"]) == ["info", "failed", "failed", "info"]  # WARN with 'denied' and ERROR level both fail
    assert df.loc[0, "resource"] == "/home" and df.loc[0, "message"] == "page rendered"


def test_level_column_error_class_marks_failure_even_without_failure_words(tmp_path):
    path = tmp_path / "l.csv"
    path.write_text("timestamp,level,message\n2025-01-01 10:00:00,ERROR,something odd happened\n2025-01-01 10:00:01,INFO,all fine\n")
    assert list(load_logs(path)["status"]) == ["failed", "info"]


def test_resource_is_extracted_from_message_text(tmp_path):
    path = tmp_path / "m.csv"
    path.write_text('timestamp,message\n2025-01-01 10:00:00,"served GET /api/items?id=3 to client"\n2025-01-01 10:00:01,"receiving block blk_-123 src: x"\n')
    df = load_logs(path)
    assert list(df["resource"]) == ["/api/items?id=3", "blk_-123"]
