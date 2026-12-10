"""Turns a DataFrame into a short text description that an AI agent can read."""

import pandas as pd

MAX_COLUMNS = 60


def profile_table(df: pd.DataFrame, sample_rows: int = 5, top_values: int = 5) -> str:
    lines = [f"rows: {len(df)}", f"columns: {len(df.columns)}"]
    for column in list(df.columns)[:MAX_COLUMNS]:
        s = df[column]
        top = ", ".join(f"{str(v)[:40]} ({n})" for v, n in s.value_counts().head(top_values).items())
        lines.append(f"- {column} | type {s.dtype} | missing {int(s.isna().sum())} | distinct {s.nunique()} | most common: {top}")
    if len(df.columns) > MAX_COLUMNS:
        lines.append(f"... {len(df.columns) - MAX_COLUMNS} more columns not shown")
    lines.append("sample rows:")
    lines.append(df.iloc[:, :MAX_COLUMNS].head(sample_rows).to_string(max_colwidth=60))
    return "\n".join(lines)
