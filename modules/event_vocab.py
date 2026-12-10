"""Keyword vocabulary that labels what KIND of event a log line is. Heuristics, not understanding:
other languages or unusual wording will be missed."""

import re

import pandas as pd

# Highest priority first. A line gets the first category whose pattern matches.
CATEGORY_PATTERNS = [
    ("denied", r"denied|forbidden|not permitted|unauthori[sz]ed|permission"),
    ("privilege", r"\bsudo\b|\bsu\b:|setuid|privilege|escalat|added to (?:group|sudoers)|elevat|\brunas\b|root login"),
    ("crash", r"crash|segfault|segmentation fault|core dumped|fatal exception|\bkilled\b|out of memory|\boom\b|exited abnormally|terminated unexpectedly|\bpanic\b|\banr\b"),
    ("restart", r"restart|reboot"),
    ("disconnect", r"disconnect|connection (?:reset|lost|closed|refused|timed out|broken|shutdown)|closed socket|closing socket|broken pipe|shut ?down"),
]
START_PATTERN = r"\bstart(?:ed|ing|up)?\b|initiali[sz]ed|listening on"
ERROR_LEVELS = {"ERROR", "ERR", "FATAL", "CRITICAL", "CRIT", "SEVERE", "EMERG", "ALERT", "E", "F"}

# Sequences: ordered categories that, seen for the same entity inside the window, are unusual together.
SEQUENCES = [
    {"name": "denied_then_privilege_then_success", "steps": ["denied", "privilege", "success"], "window_min": 10, "entities": ["username", "source_ip"]},
    {"name": "crash_loop", "steps": ["start", "crash", "start", "crash"], "window_min": 15, "entities": ["device"]},
    {"name": "failure_success_then_privilege", "steps": ["failure", "success", "privilege"], "window_min": 15, "entities": ["username", "source_ip"]},
]


def categorize(message: pd.Series, status: pd.Series) -> pd.Series:
    """One category per row: denied, privilege, crash, restart, disconnect, failure, start, success or other."""
    message = message.fillna("")
    category = pd.Series("other", index=message.index)
    category[status == "success"] = "success"
    category[message.str.contains(START_PATTERN, case=False, regex=True)] = "start"
    category[status == "failed"] = "failure"
    for name, pattern in reversed(CATEGORY_PATTERNS):  # lowest priority first so higher priority overwrites
        category[message.str.contains(pattern, case=False, regex=True)] = name
    return category
