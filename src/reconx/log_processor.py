"""Read, validate and clean authentication logs. No detection logic here."""

from pathlib import Path

import pandas as pd

from reconx.config import REQUIRED_COLUMNS


class LogError(ValueError):
    """Raised when a log file cannot be used. The message is safe to show to the user."""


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


def validate_logs(df: pd.DataFrame) -> None:
    """Raise LogError if columns are missing, there are no rows, or timestamps are bad."""
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise LogError(f"Missing required columns: {', '.join(missing)}")
    if df.empty:
        raise LogError("The dataset has no log rows.")
    if df[REQUIRED_COLUMNS].isna().any().any():
        raise LogError("Some rows have empty values. Every field is required.")
    parsed = pd.to_datetime(df["timestamp"], errors="coerce")
    if parsed.isna().any():
        bad_rows = (parsed.isna().to_numpy().nonzero()[0] + 2).tolist()  # +2 = header + 1-based
        raise LogError(f"Invalid timestamps on CSV line(s): {bad_rows[:5]}")


def normalize_logs(df: pd.DataFrame) -> pd.DataFrame:
    """Return a clean copy: trimmed text, lowercase labels, real datetimes, sorted by time."""
    clean = df[REQUIRED_COLUMNS].copy()
    for column in REQUIRED_COLUMNS:
        clean[column] = clean[column].str.strip()
    for column in ["username", "event_type", "status"]:
        clean[column] = clean[column].str.lower()
    clean["timestamp"] = pd.to_datetime(clean["timestamp"])
    return clean.sort_values("timestamp", kind="stable").reset_index(drop=True)


def load_logs(path: str | Path) -> pd.DataFrame:
    """Load, validate and normalize a log file in one call."""
    df = load_csv(path)
    validate_logs(df)
    return normalize_logs(df)
