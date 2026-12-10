"""Read any CSV log file and turn it into the standard ReconX columns. No detection logic here.

Standard columns: timestamp, username, source_ip, device, resource, event_type, status, category, message.
A file can supply them as real columns, or ReconX can pull username / IP / status / resource out of a
free-text message column (like the 'Content' column in syslog exports). `category` is worked out by Python.
"""

import json
import re
from pathlib import Path

import pandas as pd

from config.settings import ASSUMED_YEAR
from modules.event_vocab import ERROR_LEVELS, categorize

STANDARD_COLUMNS = ["timestamp", "username", "source_ip", "device", "resource", "event_type", "status", "category", "message"]
FIELDS = ["timestamp", "username", "source_ip", "event_type", "status", "device", "resource", "message", "level"]  # mappable
SYSLOG = "Month + Date + Time (syslog style)"  # special timestamp source

# Column-name guesses (names are compared lowercase with symbols removed).
ALIASES = {
    "timestamp": ["timestamp", "datetime", "eventtime", "ts", "loggedat", "createdat", "date", "time"],
    "username": ["username", "user", "userid", "account", "accountname", "targetusername", "subjectusername", "ruser", "login"],
    "source_ip": ["sourceip", "srcip", "ip", "ipaddress", "clientip", "remoteip", "remoteaddr", "remotehost", "rhost", "src", "fromip"],
    "event_type": ["eventtype", "action", "activity", "category", "eventname", "type"],
    "status": ["status", "result", "outcome", "success", "eventstatus", "loginstatus", "authresult", "statuscode", "httpstatus", "responsecode"],
    "device": ["device", "hostname", "host", "workstation", "computer", "machine", "component"],
    "resource": ["resource", "path", "url", "uri", "endpoint", "requestpath", "file", "filename", "object", "query", "request"],
    "message": ["content", "message", "msg", "logmessage", "text", "description", "rawlog", "raw", "log", "details"],
    "level": ["level", "loglevel", "severity", "priority", "sev"],
}
STRONG_TIME_NAMES = ALIASES["timestamp"][:6]

FAILED = re.compile(r"fail|invalid|denied|refused|unknown|error|reject|incorrect|^\s*(?:401|403)\s*$", re.I)
SUCCESS = re.compile(r"accepted|success|succe|session opened|logged in|\bok\b|allow|^\s*(?:2\d\d|30[0-8])\s*$", re.I)
LOGOUT = re.compile(r"session closed|log.?out|log.?off|logged out|disconnect", re.I)
LOGIN = re.compile(r"authenticat|password|log.?in|log.?on|session opened|accepted|check pass|invalid user|kerberos|ssh", re.I)


class LogError(ValueError):
    """Raised when a log file cannot be used. The message is safe to show to the user."""


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def load_csv(path: str | Path) -> pd.DataFrame:
    """Read a CSV file into a DataFrame (everything as text, no cleaning yet)."""
    try:
        return pd.read_csv(path, dtype=str)
    except FileNotFoundError:
        raise LogError(f"File not found: {path}") from None
    except pd.errors.EmptyDataError:
        raise LogError("The CSV file is empty.") from None
    except (pd.errors.ParserError, UnicodeDecodeError) as exc:
        raise LogError(f"The file is not a valid CSV: {exc}") from exc


def _read_text(source) -> str:
    if hasattr(source, "read"):
        return source.read().decode("utf-8", errors="replace")
    try:
        return Path(source).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise LogError(f"File not found: {source}") from None


def _load_json(source) -> pd.DataFrame:
    text = _read_text(source).strip()
    if not text:
        raise LogError("The file is empty.")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:  # JSON Lines: one object per line
        try:
            data = [json.loads(line) for line in text.splitlines() if line.strip()]
        except json.JSONDecodeError as exc:
            raise LogError(f"The file is not valid JSON or JSON Lines: {exc}") from exc
    if isinstance(data, dict):  # {"events": [...]} -> use the first list of records inside
        data = next((v for v in data.values() if isinstance(v, list)), [data])
    if not data or not all(isinstance(r, dict) for r in data):
        raise LogError("Expected JSON records (a list of objects).")
    df = pd.json_normalize(data)
    return df.astype(str).where(df.notna())  # same all-text shape as the CSV path


SYSLOG_LINE = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.+?)(?:\[(\d+)\])?:\s+(.*)$")
LOGCAT_LINE = re.compile(r"^(\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+(.+?):\s?(.*)$")
ACCESS_LINE = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)(?:\s+(\S+))?"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
WEB_LOGIN_PATH = re.compile(r"login|signin|log-in|auth|admin|password", re.I)
LEVEL_WORD = re.compile(r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|FATAL|SEVERE)\b", re.I)
# Timestamp styles found anywhere in a line, tried when no dedicated parser fits. (name, regex)
TIMESTAMP_STYLES = [
    ("iso", re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")),
    ("apache", re.compile(r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?")),
    ("logcat", re.compile(r"\b\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?")),
    ("syslog", re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}")),
    ("slash", re.compile(r"\d{1,2}/\d{1,2}/\d{4}[ T]\d{2}:\d{2}:\d{2}")),
]
MIN_STRUCTURED_SHARE = 0.5  # a dedicated parser is used when at least this share of lines fit it


def _read_log_lines(source) -> list[str]:
    text = _read_text(source)
    if "\x00" in text[:4000]:
        raise LogError("This looks like a binary file, not a text log.")
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise LogError("The file is empty.")
    return lines


def _matches(lines: list[str], pattern: re.Pattern) -> list[tuple]:
    return [m.groups() for line in lines if (m := pattern.match(line.strip()))]


def _timestamp_text(text: pd.Series, style: str) -> pd.Series:
    """Turn the matched timestamp text of one style into 'YYYY-MM-DD HH:MM:SS' (blank when unreadable)."""
    text = text.str.strip().str.replace(r"\s+", " ", regex=True)
    if style == "iso":
        parsed = pd.to_datetime(text.str.replace(",", "."), format="ISO8601", errors="coerce", utc=True).dt.tz_localize(None)
    elif style == "apache":
        parsed = pd.to_datetime(text.str.slice(0, 20), format="%d/%b/%Y:%H:%M:%S", errors="coerce")
    elif style == "logcat":
        parsed = pd.to_datetime(f"{ASSUMED_YEAR}-" + text, errors="coerce")
    elif style == "syslog":
        parsed = pd.to_datetime(text + f" {ASSUMED_YEAR}", format="%b %d %H:%M:%S %Y", errors="coerce")
    else:
        parsed = pd.to_datetime(text, errors="coerce")  # month/day/year
    return parsed.dt.strftime("%Y-%m-%d %H:%M:%S")


def _parse_syslog(lines):
    rows = _matches(lines, SYSLOG_LINE)
    if len(rows) / len(lines) < MIN_STRUCTURED_SHARE:
        return None
    return pd.DataFrame(rows, columns=["Month", "Date", "Time", "LogHost", "Component", "PID", "Content"])


def _parse_logcat(lines):
    rows = _matches(lines, LOGCAT_LINE)
    if len(rows) / len(lines) < MIN_STRUCTURED_SHARE:
        return None
    df = pd.DataFrame(rows, columns=["Day", "Clock", "PID", "TID", "Level", "Component", "Content"])
    df.insert(0, "timestamp", _timestamp_text(df.pop("Day") + " " + df.pop("Clock"), "logcat"))
    return df


def _parse_access_log(lines):
    rows = _matches(lines, ACCESS_LINE)
    if len(rows) / len(lines) < MIN_STRUCTURED_SHARE:
        return None
    cols = ["ClientIP", "Identity", "User", "timestamp", "Method", "Path", "Protocol", "StatusCode", "Bytes", "Referrer", "UserAgent"]
    df = pd.DataFrame(rows, columns=cols)
    df["timestamp"] = _timestamp_text(df["timestamp"], "apache")
    df["EventType"] = df["Path"].str.contains(WEB_LOGIN_PATH).map({True: "login", False: "request"})
    return df


def _parse_generic(lines):
    """Any other text log: find the timestamp style used in most lines, keep the rest of the line as Content."""
    series = pd.Series(lines)
    best = max(((style, series.str.extract(f"({rx.pattern})")[0]) for style, rx in TIMESTAMP_STYLES), key=lambda t: t[1].notna().sum())
    style, found = best
    out = pd.DataFrame({"LineNo": range(1, len(lines) + 1)})
    if found.notna().mean() >= 0.3:
        rx = dict(TIMESTAMP_STYLES)[style]
        out["timestamp"] = _timestamp_text(found.fillna(""), style).replace("", pd.NA).ffill().bfill()  # continuation lines inherit the previous time
        content = series.str.replace(rx, " ", n=1, regex=True)
    else:
        content = series
    level = content.str.extract(LEVEL_WORD)[0].str.upper()
    if level.notna().any():
        out["Level"] = level
    out["Content"] = content.str.replace(r"^[\s\[\]\-:|,]+", "", regex=True).str.strip()
    return out


def _load_text_log(source) -> pd.DataFrame:
    """Read any plain-text log. Known formats get split into fields; anything else still loads."""
    lines = _read_log_lines(source)
    for parser in (_parse_syslog, _parse_logcat, _parse_access_log):
        df = parser(lines)
        if df is not None:
            return df
    return _parse_generic(lines)


def load_table(source, name: str | None = None) -> pd.DataFrame:
    """Read CSV, TSV, JSON, JSON Lines or any plain-text log into an all-text DataFrame. `name` tells the type of an upload."""
    kind = (name or str(source)).lower()
    if kind.endswith((".json", ".jsonl", ".ndjson")):
        return _load_json(source)
    if kind.endswith(".tsv"):
        try:
            return pd.read_csv(source, sep="\t", dtype=str)
        except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError) as exc:
            raise LogError(f"The file is not a valid TSV: {exc}") from exc
    if kind.endswith(".csv"):
        return load_csv(source)
    return _load_text_log(source)  # .log, .txt, no extension, anything else


NULL_MARKERS = {"", "-", "n/a", "na", "null", "none", "nan"}


def clean_original(raw: pd.DataFrame) -> pd.DataFrame:
    """Tidy the data but keep it in its ORIGINAL shape: same columns, same order, same meaning.
    Trims whitespace, turns empty markers ('', '-', 'N/A', 'null'...) into real blanks, drops fully empty rows.
    Duplicate rows are kept, because identical repeated log lines are real events."""
    cleaned = raw.apply(lambda col: col.str.strip() if col.dtype == "object" or str(col.dtype).startswith("str") else col)
    cleaned = cleaned.apply(lambda col: col.mask(col.str.lower().isin(NULL_MARKERS)) if col.dtype == "object" or str(col.dtype).startswith("str") else col)
    return cleaned.dropna(how="all").reset_index(drop=True)


def has_syslog_parts(columns) -> bool:
    keys = {_key(c) for c in columns}
    return {"month", "time"} <= keys and bool({"date", "day"} & keys)


def detect_mapping(df: pd.DataFrame) -> dict[str, str | None]:
    """Guess which file column holds each standard field (None = not found)."""
    by_key = {_key(c): c for c in df.columns}
    mapping: dict[str, str | None] = {}
    used: set[str] = set()
    for field in FIELDS:
        names = ALIASES[field]
        if field == "timestamp":
            strong = next((by_key[n] for n in STRONG_TIME_NAMES if n in by_key), None)
            if strong:
                mapping[field] = strong
                used.add(strong)
                continue
            if has_syslog_parts(df.columns):
                mapping[field] = SYSLOG
                continue
        match = next((by_key[n] for n in names if n in by_key and by_key[n] not in used), None)
        mapping[field] = match
        if match:
            used.add(match)
    return mapping


def _build_timestamp(raw: pd.DataFrame, source: str | None) -> pd.Series:
    if source is None:
        raise LogError("No timestamp column found, so events cannot be put in time order. Choose which column holds the event time.")
    if source == SYSLOG:
        by_key = {_key(c): c for c in raw.columns}
        day = by_key.get("date") or by_key["day"]
        text = raw[by_key["month"]].str.strip() + " " + raw[day].str.strip() + f" {ASSUMED_YEAR} " + raw[by_key["time"]].str.strip()
        return pd.to_datetime(text, format="%b %d %Y %H:%M:%S", errors="coerce")
    return pd.to_datetime(raw[source].str.strip(), errors="coerce")


def _extract_from_message(message: pd.Series) -> pd.DataFrame:
    """Pull username, IP, status, event type and resource out of free text."""
    message = message.fillna("")
    ip = (
        message.str.extract(r"rhost=(\S+)")[0]
        .fillna(message.str.extract(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})")[0])
        .fillna(message.str.extract(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")[0])
    )
    user = message.str.extract(r"\buser=([^\s;]+)")[0]
    for pattern in [r"\bfor (?:invalid user |user )?([\w.\-]+) (?:from|by)\b", r"\bfor user ([\w.\-]+)", r"\binvalid user ([\w.\-]+)"]:
        user = user.fillna(message.str.extract(pattern)[0])
    status = pd.Series("info", index=message.index)
    status[message.str.contains(SUCCESS) | message.str.contains(LOGOUT)] = "success"
    status[message.str.contains(FAILED)] = "failed"
    event = pd.Series("other", index=message.index)
    event[message.str.contains(LOGIN)] = "login"
    event[message.str.contains(LOGOUT)] = "logout"
    event[message.str.contains(r"connection from", case=False)] = "connection"
    resource = (
        message.str.extract(r"\b(?:GET|POST|PUT|DELETE|HEAD|PATCH)\s+(\S+)")[0]
        .fillna(message.str.extract(r"\b(blk_-?\d+)\b")[0])
        .fillna(message.str.extract(r"(?<![\w.:/])(/[A-Za-z_][\w\-./%~@+]*)")[0])
    )
    return pd.DataFrame({"username": user, "source_ip": ip, "status": status, "event_type": event, "resource": resource})


def _normalize_status(value: pd.Series) -> pd.Series:
    low = value.str.strip().str.lower()
    out = low.copy()
    out[low.str.contains(SUCCESS, na=False)] = "success"
    out[low.str.contains(FAILED, na=False)] = "failed"  # failure wins if both words appear
    return out


def _normalize_event(value: pd.Series) -> pd.Series:
    low = value.str.strip().str.lower()
    out = low.copy()
    out[low.str.contains(LOGIN, na=False)] = "login"
    out[low.str.contains(LOGOUT, na=False)] = "logout"
    return out


def validate_logs(df: pd.DataFrame, mapping: dict[str, str | None] | None = None) -> dict[str, str | None]:
    """Check the file can be analyzed. Returns the mapping used. Raises LogError otherwise."""
    if df.empty:
        raise LogError("The dataset has no log rows.")
    mapping = mapping or detect_mapping(df)
    for field, source in mapping.items():
        if source and source != SYSLOG and source not in df.columns:
            raise LogError(f"Mapped column '{source}' for {field} does not exist in the file.")
    parsed = _build_timestamp(df, mapping.get("timestamp"))
    if parsed.isna().all():
        raise LogError("Could not read any timestamps from the chosen timestamp column.")
    if parsed.isna().any():
        bad = (parsed.isna().to_numpy().nonzero()[0] + 2).tolist()  # +2 = header + 1-based
        raise LogError(f"Invalid timestamps on CSV line(s): {bad[:5]}")
    if not (mapping.get("status") or mapping.get("message") or mapping.get("level")):
        raise LogError("Cannot tell successful from failed events: choose a status, level or message column.")
    return mapping


def normalize_logs(df: pd.DataFrame, mapping: dict[str, str | None] | None = None) -> pd.DataFrame:
    """Return the standard columns: trimmed text, lowercase labels, real datetimes, sorted by time."""
    mapping = mapping or detect_mapping(df)
    message = df[mapping["message"]].str.strip() if mapping.get("message") else pd.Series(pd.NA, index=df.index)
    found = _extract_from_message(message) if mapping.get("message") else pd.DataFrame(index=df.index)

    def column(field: str) -> pd.Series:
        base = df[mapping[field]].str.strip() if mapping.get(field) and mapping[field] != SYSLOG else pd.Series(pd.NA, index=df.index)
        base = base.replace("", pd.NA)
        return base.fillna(found[field]) if field in found else base

    clean = pd.DataFrame({"timestamp": _build_timestamp(df, mapping.get("timestamp"))})
    clean["source_ip"] = column("source_ip").fillna("unknown")
    user = column("username").fillna("")
    # No user name: group by source instead, so one attacker is not mixed with another.
    clean["username"] = user.where(user.str.lower().ne("") & user.str.lower().ne("unknown"), "unknown@" + clean["source_ip"])
    clean["username"] = clean["username"].str.lower()
    clean["device"] = column("device").fillna("unknown")
    clean["resource"] = column("resource").fillna("")
    clean["event_type"] = _normalize_event(column("event_type").fillna("event"))
    clean["status"] = _normalize_status(column("status").fillna("info"))
    if mapping.get("level"):  # an error-class log level means the event itself failed
        level = df[mapping["level"]].str.strip().str.upper()
        clean.loc[level.isin(ERROR_LEVELS), "status"] = "failed"
    clean["message"] = message.fillna("")
    clean["category"] = categorize(clean["message"], clean["status"])
    return clean[STANDARD_COLUMNS].sort_values("timestamp", kind="stable").reset_index(drop=True)


def load_logs(path, mapping: dict[str, str | None] | None = None, name: str | None = None) -> pd.DataFrame:
    """Load, validate and normalize a log file in one call."""
    raw = load_table(path, name)
    mapping = validate_logs(raw, mapping)
    return normalize_logs(raw, mapping)


def to_csv_bytes(df: pd.DataFrame) -> bytes:
    """CSV download of a cleaned table. It can be loaded back into ReconX as-is."""
    return df.to_csv(index=False).encode("utf-8")
