"""Deterministic detection rules. Plain Python/pandas only: no LLM is involved here.

Works on the standard columns produced by log_processor. An "entity" is a username, a source IP or a
device (process / service / host). Placeholder values such as 'unknown' are never treated as entities.
"""

from dataclasses import asdict, dataclass, field

import pandas as pd

from config import settings
from modules.event_vocab import SEQUENCES

ENTITY_COLUMNS = ["username", "source_ip", "device"]
PLACEHOLDERS = {"", "unknown", "unknown@unknown", "-", "nan", "none"}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Alert:
    rule: str
    severity: str  # fixed per rule (low/medium/high), not an AI judgement
    entity_type: str  # username / source_ip / device, or "all" for log-wide alerts
    entity: str
    username: str
    source_ip: str
    device: str
    summary: str
    first_seen: str
    last_seen: str
    evidence: list[dict]  # the log rows behind the alert (capped), each with all standard columns
    evidence_total: int = 0
    rows: frozenset = field(default_factory=frozenset, repr=False, compare=False)  # row ids, used to drop duplicates

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("rows")
        return data


@dataclass
class Incident:
    id: str
    severity: str
    rules: list[str]
    entities: list[str]
    first_seen: str
    last_seen: str
    alerts: list[dict]

    @property
    def summary(self) -> str:
        who = ", ".join(self.entities[:4]) or "several entities"
        return f"{len(self.alerts)} alert(s) from {', '.join(self.rules)} involving {who}"

    def to_dict(self) -> dict:
        return {**asdict(self), "summary": self.summary}


# ---------- helpers ----------

def _is_entity(value) -> bool:
    return isinstance(value, str) and value.strip().lower() not in PLACEHOLDERS


def _names(series: pd.Series, limit: int = 5) -> str:
    values = sorted(series.dropna().astype(str).unique())
    return ", ".join(values) if len(values) <= limit else f"({len(values)} different)"


def _make_alert(rule: str, severity: str, summary: str, rows: pd.DataFrame, entity_type: str = "all", entity: str = "") -> Alert:
    shown = rows.head(settings.MAX_EVIDENCE_ROWS_STORED)
    evidence = shown.assign(timestamp=shown["timestamp"].astype(str)).to_dict("records")
    return Alert(
        rule=rule,
        severity=severity,
        entity_type=entity_type,
        entity=entity,
        username=_names(rows["username"]),
        source_ip=_names(rows["source_ip"]),
        device=_names(rows["device"]),
        summary=summary,
        first_seen=str(rows["timestamp"].min()),
        last_seen=str(rows["timestamp"].max()),
        evidence=evidence,
        evidence_total=len(rows),
        rows=frozenset(rows.index),
    )


def _entities(df: pd.DataFrame, columns=ENTITY_COLUMNS):
    """Yield (column, value, that entity's rows) for every real entity."""
    for column in columns:
        for value, rows in df.groupby(column, sort=False):
            if _is_entity(value):
                yield column, value, rows


def _bursts(rows: pd.DataFrame, window_min: int, threshold: int) -> list[pd.DataFrame]:
    """Find groups of at least `threshold` rows that all fall inside one time window (original index kept)."""
    times = rows["timestamp"].to_numpy()
    window = pd.Timedelta(minutes=window_min).to_timedelta64()
    found, start, n = [], 0, len(rows)
    while start < n:
        end = start
        while end + 1 < n and times[end + 1] - times[start] <= window:
            end += 1
        if end - start + 1 >= threshold:
            found.append(rows.iloc[start : end + 1])
            start = end + 1
        else:
            start += 1
    return found


def _dedupe(alerts: list[Alert], overlap: float = 0.8) -> list[Alert]:
    """Within one rule, drop an alert whose rows are mostly inside a bigger alert (same rows seen via user AND ip)."""
    kept: list[Alert] = []
    for alert in sorted(alerts, key=lambda a: -len(a.rows)):
        if not any(len(alert.rows & k.rows) >= overlap * len(alert.rows) for k in kept):
            kept.append(alert)
    return sorted(kept, key=lambda a: a.first_seen)


# ---------- rules ----------

def detect_repeated_failure_burst(df: pd.DataFrame) -> list[Alert]:
    """Rule 1: several failures involving the same user, IP or service in a short time."""
    failed = df[df["status"] == "failed"]
    alerts = []
    for column, value, rows in _entities(failed):
        for burst in _bursts(rows, settings.FAILURE_BURST_WINDOW_MIN, settings.FAILURE_BURST_COUNT):
            summary = f"{len(burst)} failures involving {column} '{value}' within {settings.FAILURE_BURST_WINDOW_MIN} minutes"
            alerts.append(_make_alert("repeated_failure_burst", "medium", summary, burst, column, value))
    return _dedupe(alerts)


def detect_activity_spike(df: pd.DataFrame) -> tuple[list[Alert], str | None]:
    """Rule 2: far more events in one time bin than that entity's normal rate."""
    bin_size = pd.Timedelta(minutes=settings.SPIKE_BIN_MIN)
    bins = df["timestamp"].dt.floor(bin_size)
    scopes = [("all", "", df)]
    for column in ["device", "source_ip"]:
        top = [v for v in df[column].value_counts().index if _is_entity(v)][:20]
        scopes += [(column, v, df[df[column] == v]) for v in top]
    alerts, enough_history = [], False
    for column, value, rows in scopes:
        counts = rows.groupby(bins[rows.index]).size()
        if len(counts) < settings.SPIKE_MIN_ACTIVE_BINS:
            continue
        enough_history = True
        median = counts.median()
        mad = max((counts - median).abs().median(), 1)
        limit = max(settings.SPIKE_MIN_EVENTS, median + settings.SPIKE_MAD_K * mad)
        spiking = list(counts[counts > limit].index)
        # merge neighbouring spike bins into one alert
        groups, current = [], []
        for b in spiking:
            if current and b - current[-1] > bin_size:
                groups.append(current)
                current = []
            current.append(b)
        groups += [current] if current else []
        for group in groups:
            spike_rows = rows[bins[rows.index].isin(group)]
            who = "the whole log" if column == "all" else f"{column} '{value}'"
            summary = f"{len(spike_rows)} events for {who} within {len(group)} minute(s), normal is about {median:.0f} per minute"
            alerts.append(_make_alert("activity_spike", "medium", summary, spike_rows, column, value))
    note = None if enough_history else f"activity_spike skipped: no entity has {settings.SPIKE_MIN_ACTIVE_BINS} active minutes to learn a normal rate from."
    return _dedupe(alerts), note


def detect_unusual_source(df: pd.DataFrame) -> tuple[list[Alert], str | None]:
    """Rule 3: an entity starts interacting with an IP/device it did not use in the baseline period."""
    start, end = df["timestamp"].min(), df["timestamp"].max()
    if start == end:
        return [], "unusual_source skipped: all events have the same timestamp."
    cutoff = start + (end - start) * settings.BASELINE_FRACTION
    baseline, later = df[df["timestamp"] <= cutoff], df[df["timestamp"] > cutoff]
    alerts, had_baseline = [], False
    for entity_col, attr in [("username", "source_ip"), ("username", "device"), ("device", "source_ip")]:
        sizes = baseline.groupby(entity_col).size()
        known = baseline.groupby(entity_col)[attr].agg(set)
        for entity in sizes[sizes >= settings.MIN_BASELINE_EVENTS].index:
            if not _is_entity(entity):
                continue
            had_baseline = True
            rows = later[(later[entity_col] == entity) & ~later[attr].isin(known[entity]) & later[attr].map(_is_entity)]
            if rows.empty:
                continue
            if entity_col == "device":  # a busy service sees many clients: one alert listing them
                first_per_value = rows.drop_duplicates(attr)
                summary = f"{entity_col} '{entity}' was contacted by {len(first_per_value)} {attr} value(s) not seen in the baseline"
                alerts.append(_make_alert("unusual_source", "medium", summary, first_per_value, entity_col, entity))
                continue
            for value, group in rows.groupby(attr):
                summary = f"{entity_col} '{entity}' used {attr} '{value}', not seen in its baseline ({len(group)} event(s))"
                alerts.append(_make_alert("unusual_source", "medium", summary, group, entity_col, entity))
    note = None if had_baseline else f"unusual_source skipped: no entity has {settings.MIN_BASELINE_EVENTS} events in the first {settings.BASELINE_FRACTION:.0%} of the log."
    return alerts, note


def detect_failure_then_success(df: pd.DataFrame) -> list[Alert]:
    """Rule 4: a success shortly after repeated failures involving the same entity."""
    window = pd.Timedelta(minutes=settings.SUCCESS_AFTER_FAILURE_WINDOW_MIN)
    outcomes = df[df["status"].isin(["failed", "success"])]
    alerts = []
    for column, value, rows in _entities(outcomes):
        run: list = []  # index labels of consecutive failures
        for idx, status, when in zip(rows.index, rows["status"], rows["timestamp"]):
            if status == "failed":
                run.append(idx)
                continue
            if len(run) >= settings.FAILURES_BEFORE_SUCCESS and when - rows.loc[run[0], "timestamp"] <= window:
                summary = f"Success for {column} '{value}' after {len(run)} failures in a row"
                alerts.append(_make_alert("failure_then_success", "high", summary, rows.loc[run + [idx]], column, value))
            run = []
    return _dedupe(alerts)


def detect_repeated_resource_access(df: pd.DataFrame) -> tuple[list[Alert], str | None]:
    """Rule 5: the same entity touching the same resource over and over."""
    with_resource = df[df["resource"].map(_is_entity)]
    if with_resource.empty:
        return [], "repeated_resource_access skipped: the log has no file/URL/endpoint information."
    alerts = []
    for column in ["username", "source_ip"]:
        for (value, resource), rows in with_resource.groupby([column, "resource"], sort=False):
            if not _is_entity(value):
                continue
            for burst in _bursts(rows, settings.RESOURCE_ACCESS_WINDOW_MIN, settings.RESOURCE_ACCESS_COUNT):
                summary = f"{column} '{value}' accessed '{resource}' {len(burst)} times within {settings.RESOURCE_ACCESS_WINDOW_MIN} minutes"
                alerts.append(_make_alert("repeated_resource_access", "medium", summary, burst, column, value))
    return _dedupe(alerts), None


def detect_unexpected_activity_time(df: pd.DataFrame) -> tuple[list[Alert], str | None]:
    """Rule 6: events in hours that the same entity is almost never active in."""
    if df["timestamp"].dt.normalize().nunique() < settings.MIN_DAYS_FOR_ACTIVITY_PATTERN:
        return [], f"unexpected_activity_time skipped: the log spans fewer than {settings.MIN_DAYS_FOR_ACTIVITY_PATTERN} days, too short to know anyone's usual hours."
    alerts = []
    for column, value, rows in _entities(df, ["username", "source_ip"]):
        if len(rows) < settings.MIN_EVENTS_FOR_ACTIVITY_PATTERN:
            continue
        hours = rows["timestamp"].dt.hour
        regular = hours.value_counts(normalize=True)
        regular = [h for h, share in regular.items() if share >= settings.ACTIVE_HOUR_SHARE]
        if not regular:
            continue

        def hours_away(h: int) -> int:  # distance on the 24h clock to the nearest regular hour
            return min(min(abs(h - r), 24 - abs(h - r)) for r in regular)

        odd = rows[hours.map(hours_away) >= settings.OFF_HOURS_DISTANCE]
        for day, group in odd.groupby(odd["timestamp"].dt.date):
            summary = f"{len(group)} event(s) for {column} '{value}' on {day}, at least {settings.OFF_HOURS_DISTANCE} hours away from its regular hours {sorted(regular)}"
            alerts.append(_make_alert("unexpected_activity_time", "medium", summary, group, column, value))
    return _dedupe(alerts), None


def detect_repeated_disconnection_restart(df: pd.DataFrame) -> list[Alert]:
    """Rule 7: a service or connection keeps dropping, crashing or restarting."""
    interruptions = df[df["category"].isin(["disconnect", "crash", "restart"])]
    alerts = []
    for column, value, rows in _entities(interruptions, ["device", "source_ip"]):
        for burst in _bursts(rows, settings.RESTART_WINDOW_MIN, settings.RESTART_COUNT):
            kinds = ", ".join(sorted(burst["category"].unique()))
            summary = f"{len(burst)} interruptions ({kinds}) involving {column} '{value}' within {settings.RESTART_WINDOW_MIN} minutes"
            alerts.append(_make_alert("repeated_disconnection_restart", "medium", summary, burst, column, value))
    return _dedupe(alerts)


def detect_event_sequence(df: pd.DataFrame) -> list[Alert]:
    """Rule 8: a predefined ordered chain of event categories for one entity inside a time window."""
    alerts = []
    for seq in SEQUENCES:
        window = pd.Timedelta(minutes=seq["window_min"])
        steps = seq["steps"]
        for column, value, rows in _entities(df, seq["entities"]):
            cats, times, index = rows["category"].tolist(), rows["timestamp"].tolist(), rows.index.tolist()
            i = 0
            while i < len(rows):
                if cats[i] != steps[0]:
                    i += 1
                    continue
                matched, pos = [i], i
                for step in steps[1:]:
                    nxt = next((j for j in range(pos + 1, len(rows)) if times[j] - times[i] <= window and cats[j] == step), None)
                    if nxt is None:
                        break
                    matched.append(nxt)
                    pos = nxt
                if len(matched) == len(steps):
                    summary = f"Sequence '{seq['name']}' ({' -> '.join(steps)}) for {column} '{value}' within {seq['window_min']} minutes"
                    alerts.append(_make_alert("event_sequence_anomaly", "medium", summary, rows.loc[[index[j] for j in matched]], column, value))
                    i = matched[-1] + 1
                else:
                    i += 1
    return _dedupe(alerts)


# ---------- running everything ----------

def detect_with_notes(df: pd.DataFrame) -> tuple[list[Alert], list[str]]:
    """Run every rule. Returns alerts (time order) and notes about rules that could not be evaluated or were capped."""
    df = df.sort_values("timestamp", kind="stable")
    notes: list[str] = []
    results = [
        ("repeated_failure_burst", detect_repeated_failure_burst(df)),
        ("activity_spike", detect_activity_spike(df)),
        ("unusual_source", detect_unusual_source(df)),
        ("failure_then_success", detect_failure_then_success(df)),
        ("repeated_resource_access", detect_repeated_resource_access(df)),
        ("unexpected_activity_time", detect_unexpected_activity_time(df)),
        ("repeated_disconnection_restart", detect_repeated_disconnection_restart(df)),
        ("event_sequence_anomaly", detect_event_sequence(df)),
    ]
    alerts: list[Alert] = []
    for name, result in results:
        found, note = result if isinstance(result, tuple) else (result, None)
        if note:
            notes.append(note)
        if len(found) > settings.MAX_ALERTS_PER_RULE:
            notes.append(f"{name}: {len(found)} alerts found, showing the first {settings.MAX_ALERTS_PER_RULE}.")
            found = found[: settings.MAX_ALERTS_PER_RULE]
        alerts += found
    return sorted(alerts, key=lambda a: a.first_seen), notes


def detect_all(df: pd.DataFrame) -> list[Alert]:
    """Run every rule on normalized logs and return alerts in time order."""
    return detect_with_notes(df)[0]


# ---------- incidents ----------

def _tokens(alert: dict) -> set[str]:
    """Users and IPs an alert involves. Alerts about many entities at once link to nothing."""
    tokens = set()
    for key, label in [("username", "user"), ("source_ip", "ip")]:
        text = alert.get(key) or ""
        if "(" in text:  # "(N different)"
            continue
        tokens |= {f"{label}:{v.strip()}" for v in text.split(",") if _is_entity(v.strip())}
    return tokens


def group_incidents(alerts: list) -> list[Incident]:
    """Merge alerts that share a user or IP and happen close together into incidents (one story, several rules)."""
    items = [a if isinstance(a, dict) else a.to_dict() for a in alerts]
    gap = pd.Timedelta(minutes=settings.INCIDENT_GAP_MIN)
    span = [(pd.Timestamp(a["first_seen"]), pd.Timestamp(a["last_seen"])) for a in items]
    tokens = [_tokens(a) for a in items]
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            close = span[i][0] - gap <= span[j][1] and span[j][0] - gap <= span[i][1]
            if close and tokens[i] & tokens[j]:
                parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(len(items)):
        groups.setdefault(find(i), []).append(i)

    incidents = []
    for members in groups.values():
        members_alerts = [items[i] for i in members]
        rules = sorted({a["rule"] for a in members_alerts})
        incidents.append(
            Incident(
                id="",
                severity=max((a["severity"] for a in members_alerts), key=lambda s: SEVERITY_ORDER.get(s, 0)),
                rules=rules,
                entities=sorted(set().union(*(tokens[i] for i in members))),
                first_seen=min(span[i][0] for i in members).strftime("%Y-%m-%d %H:%M:%S"),
                last_seen=max(span[i][1] for i in members).strftime("%Y-%m-%d %H:%M:%S"),
                alerts=members_alerts,
            )
        )
    incidents.sort(key=lambda inc: inc.first_seen)
    for n, inc in enumerate(incidents, 1):
        inc.id = f"INC-{n:03d}"
    return incidents
