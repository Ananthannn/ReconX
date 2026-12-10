"""ReconX Streamlit dashboard. Run with: streamlit run app.py"""

import io

import pandas as pd
import streamlit as st

from config import settings
from modules import (
    database_manager,
    detection_engine,
    investigation_manager,
    log_processor,
    preprocessing_manager,
)

st.set_page_config(page_title="ReconX", layout="wide")


def init_state() -> None:
    for key, default in {"logs": None, "alerts": [], "result": None, "error": None, "warning": None, "notes": [], "prep": None, "cleaned": None, "rule_notes": []}.items():
        st.session_state.setdefault(key, default)


def data_context(report, logs) -> str:
    """Short description of the dataset that is handed to the analyst agents."""
    span = f"{len(logs)} events from {logs['timestamp'].min()} to {logs['timestamp'].max()}."
    if report is None:
        return span
    notes = "; ".join(report.data_quality_notes) or "none noted"
    return f"{report.log_type}. {report.summary} {span} Data quality notes: {notes}"


def analyze(source, filename, mapping=None, use_ai=True) -> None:
    """Whole pipeline: load -> clean original -> crew 1 (understand data) -> Python detection -> analyst crew."""
    st.session_state.update(logs=None, alerts=[], result=None, error=None, warning=None, notes=[], prep=None, cleaned=None, rule_notes=[])
    try:
        raw = log_processor.clean_original(log_processor.load_table(source, filename))
        st.session_state.cleaned = raw  # downloadable even if the file turns out not to be a usable log
        if use_ai:
            with st.spinner("Crew 1: Data Preprocessor is studying the data..."):
                mapping, report, notes = preprocessing_manager.preprocess(raw)
        else:
            report, notes = None, []
            mapping = log_processor.validate_logs(raw, mapping)
        logs = log_processor.normalize_logs(raw, mapping)
    except log_processor.LogError as exc:
        st.session_state.error = f"Could not analyze this file: {exc}" + (" The cleaned data is still available to download below." if st.session_state.cleaned is not None else "")
        return
    alerts, rule_notes = detection_engine.detect_with_notes(logs)
    st.session_state.update(logs=logs, alerts=alerts, notes=notes, prep=report, rule_notes=rule_notes)
    if not alerts:
        return
    context = data_context(report, logs)
    try:
        with st.spinner("Analyst crew is investigating (this can take a few minutes)..."):
            result = investigation_manager.run_investigation(alerts, data_context=context)
    except investigation_manager.InvestigationError as exc:
        st.session_state.error = str(exc)
        return
    st.session_state.result = result.to_dict()
    try:
        database_manager.save_investigation(len(logs), alerts, result)
    except database_manager.DatabaseError as exc:
        st.session_state.warning = f"Result shown but NOT saved to history: {exc}"


def load_history() -> list[dict]:
    try:
        return database_manager.list_investigations()
    except database_manager.DatabaseError as exc:
        st.error(str(exc))
        return []


def show_dashboard() -> None:
    logs, alerts = st.session_state.logs, st.session_state.alerts
    history = load_history()
    cols = st.columns(4)
    cols[0].metric("Total logs processed", 0 if logs is None else len(logs))
    cols[1].metric("Suspicious events (alerts)", len(alerts))
    cols[2].metric("High-risk findings (AI, all runs)", sum(h["risk"]["risk_level"] == "High" for h in history))
    cols[3].metric("Completed investigations", len(history))


SUPPORTED = ["csv", "tsv", "json", "jsonl", "log", "txt"]  # bundled datasets shown in the dropdown


def show_log_analysis() -> None:
    uploaded = st.file_uploader("Drag and drop any log file here (CSV, TSV, JSON, or plain-text logs: syslog, Android, web server, app logs...)", key="upload")
    if uploaded:
        source, label, filename = io.BytesIO(uploaded.getvalue()), f"upload_{uploaded.name}_{uploaded.size}", uploaded.name
    else:
        files = sorted(p.name for ext in SUPPORTED for p in settings.DATA_DIR.glob(f"*.{ext}"))
        if not files:
            st.info("Upload a log file to begin.")
            return
        choice = st.selectbox("...or use a bundled dataset", files, key="dataset")
        source, label, filename = settings.DATA_DIR / choice, choice, choice
    use_ai = st.checkbox("Let the Data Preprocessor crew (AI) work out the columns", value=True, key="use_ai_prep")
    mapping = None if use_ai else choose_columns(source, label, filename)
    if st.button("Analyze Logs", key="analyze", type="primary"):
        analyze(source, filename, mapping, use_ai)
    if st.session_state.error:
        st.error(st.session_state.error)
    if st.session_state.warning:
        st.warning(st.session_state.warning)
    for note in st.session_state.notes:
        st.info(note)
    if st.session_state.prep:
        prep = st.session_state.prep
        with st.expander(f"Crew 1 (AI-generated): this looks like '{prep.log_type}'"):
            st.write(prep.summary)
            if prep.data_quality_notes:
                st.markdown("**Data quality notes:**\n" + "\n".join(f"- {n}" for n in prep.data_quality_notes))
    if st.session_state.cleaned is not None:
        cleaned = st.session_state.cleaned
        st.download_button("Download cleaned original data (CSV)", log_processor.to_csv_bytes(cleaned), "reconx_cleaned_original.csv", "text/csv", key="download_clean")
        st.caption(f"{len(cleaned)} rows, original {len(cleaned.columns)} columns kept. Whitespace trimmed, empty markers blanked, fully empty rows removed. "
                   "This is the file for data teams; the table below is the reshaped version the analysts use.")
    if st.session_state.logs is not None:
        st.subheader("Analyst-ready logs (reshaped by the preprocessing step)")
        st.dataframe(st.session_state.logs, width="stretch", height=250)
        show_incidents(st.session_state.alerts, st.session_state.rule_notes)


def choose_columns(path, label: str, filename: str) -> dict | None:
    """Manual column mapping, shown when the AI preprocessor is switched off."""
    try:
        raw = log_processor.load_table(path, filename)
    except log_processor.LogError:
        return None  # analyze() will show the same error
    if hasattr(path, "seek"):
        path.seek(0)  # analyze() reads the same upload again
    detected = log_processor.detect_mapping(raw)
    none = "(none)"
    mapping = {}
    with st.expander("Column mapping (auto-detected: adjust if wrong)", expanded=True):
        st.caption("ReconX needs a timestamp and either a status or a message column. "
                   "Username, IP and status are also read from the message text when no column exists.")
        cols = st.columns(4)
        for i, field in enumerate(log_processor.FIELDS):
            options = [none] + ([log_processor.SYSLOG] if field == "timestamp" and log_processor.has_syslog_parts(raw.columns) else []) + list(raw.columns)
            default = options.index(detected[field]) if detected[field] in options else 0
            picked = cols[i % 4].selectbox(field, options, index=default, key=f"map_{label}_{field}")
            mapping[field] = None if picked == none else picked
        if mapping["timestamp"] == log_processor.SYSLOG:
            st.caption(f"This file has no year, so {settings.ASSUMED_YEAR} is assumed. Only the order and gaps between events are used.")
    return mapping


def show_incidents(alerts, rule_notes) -> None:
    incidents = detection_engine.group_incidents(alerts)
    st.subheader(f"Detected suspicious events: {len(alerts)} alert(s) in {len(incidents)} incident(s)")
    st.caption("Deterministic Python rules, no AI. An incident groups alerts from different rules that involve the same user or IP at about the same time.")
    for note in rule_notes:
        st.caption(f"Note: {note}")
    if not alerts:
        st.success("No suspicious activity detected.")
    if len(incidents) > 30:
        st.caption(f"Showing the first 30 of {len(incidents)} incidents.")
    for inc in incidents[:30]:
        with st.expander(f"[{inc.severity.upper()}] {inc.id}: {inc.summary}"):
            st.caption(f"{inc.first_seen} to {inc.last_seen}")
            for alert in inc.alerts:
                st.markdown(f"**[{alert['severity'].upper()}] {alert['rule']}**: {alert['summary']}")
                shown, total = len(alert["evidence"]), alert.get("evidence_total", len(alert["evidence"]))
                st.dataframe(pd.DataFrame(alert["evidence"]).drop(columns=["category"], errors="ignore"), width="stretch")
                if total > shown:
                    st.caption(f"{shown} of {total} evidence rows shown.")


def show_results() -> None:
    result = st.session_state.result
    if result is None:
        st.info("Run 'Analyze Logs' in the Log Analysis tab to see results.")
        return
    render_result(result)


def render_result(result: dict) -> None:
    threat, risk, advice = result["threat"], result["risk"], result["advice"]
    st.warning(f"Everything below is AI-generated (model: {settings.OLLAMA_MODEL}). Verify it against the evidence.")
    st.subheader("Incident summary")
    st.write(advice["incident_summary"])
    st.subheader("Threat investigation findings")
    st.write(threat["summary"])
    st.markdown("**Attack patterns:** " + ", ".join(threat["attack_patterns"]))
    st.markdown("**Evidence cited:**\n" + "\n".join(f"- {e}" for e in threat["evidence"]))
    st.subheader(f"Risk level: {risk['risk_level']}")
    st.write(risk["reasoning"])
    st.markdown("**Possible impact:** " + risk["possible_impact"])
    st.subheader("Recommended security actions")
    st.markdown("\n".join(f"- {r}" for r in advice["recommendations"]))
    st.markdown("**Preventive actions:**\n" + "\n".join(f"- {a}" for a in advice["preventive_actions"]))


def show_history() -> None:
    history = load_history()
    if not history:
        st.info("No investigations yet.")
        return
    table = pd.DataFrame(
        {
            "ID": [h["id"] for h in history],
            "Time": [h["created_at"] for h in history],
            "Logs": [h["logs_analyzed"] for h in history],
            "Alerts": [len(h["alerts"]) for h in history],
            "Risk": [h["risk"]["risk_level"] for h in history],
            "Summary": [h["advice"]["incident_summary"] for h in history],
        }
    )
    st.dataframe(table, hide_index=True, width="stretch")
    picked = st.selectbox("View investigation", [h["id"] for h in history])
    chosen = next(h for h in history if h["id"] == picked)
    st.subheader("Detected incidents (Python rules)")
    for inc in detection_engine.group_incidents(chosen["alerts"]):
        st.markdown(f"- **[{inc.severity.upper()}] {inc.id}**: {inc.summary}")
    render_result(chosen)


def main() -> None:
    init_state()
    st.title("ReconX: Log Investigation")
    tabs = st.tabs(["Dashboard", "Log Analysis", "Investigation Results", "Investigation History"])
    renders = [show_dashboard, show_log_analysis, show_results, show_history]
    # Dashboard is drawn last so its numbers include the analysis that this click just ran.
    for i in [1, 2, 3, 0]:
        with tabs[i]:
            renders[i]()


main()
