# ReconX Phase Status

| Phase | Status |
|-------|--------|
| 1. Foundation | Complete: config, sample CSV, dependencies installed (imports verified) |
| 2. Log processing | Complete: `modules/log_processor.py` + 8 passing tests |
| 3. Detection engine | Complete: `modules/detection_engine.py` + 8 tests (16 total passing) |
| 4. CrewAI agents | Code + mocked tests done (23 passing); live run on sample logs worked (gemma4:e2b) |
| 5. Streamlit UI | Complete: `app.py` (4 tabs) + 3 AppTest tests (26 total passing); history is session-only until Phase 6 |
| 6. Database + final testing + README | Complete: `modules/database_manager.py`, UI wired to SQLite, 39 tests passing, live end-to-end run OK, README written |

## Phase 1 notes
- `data/sample_logs.csv`: 55 synthetic rows (2025-03-10/11), 5 users.
  - carol: 5 failures in ~90s (rule 1)
  - bob: 6 failures then success from 203.0.113.50 at 02:11 (rules 1, 2, 3, 4)
  - dave: 4 failures from unfamiliar 198.51.100.77 at 03:30 (rule 3, 4)
  - alice: success from unfamiliar IP/device at 03:12 (rule 3 context, 4)
  - erin: single failure then success, normal (benign noise)
- `config/settings.py`: paths, Ollama settings, thresholds.
- Dependencies: crewai, pandas, streamlit; dev: pytest. Ollama model: `gemma4:e2b`.

## Layout
Project follows the user-supplied flat layout: app.py, config/, data/, modules/, agents/, tools/, database/, tests/. Phase 2 code was moved from src/reconx/ (removed).

## Generic CSV support
log_processor maps any CSV (alias detection, syslog Month/Date/Time, regex extraction from a message column, manual mapping in the UI). Tested on data/Linux_2k.log_structured.csv (LogHub).

## Data flow additions
- `clean_original` keeps the uploaded file's own columns and is what users download.
- Crew 1 (data_preprocessor + preprocessing_manager): AI proposes column mapping, Python validates it and compares usable-row counts against the rule-based mapping.
- The statistics/plotting crew and AI-code execution were tried and removed.
- Inputs: CSV/TSV/JSON/JSONL/any plain-text log (syslog, Android logcat, web access logs, generic timestamped logs).

## Generic detection (replaces the four login rules)
- Eight generic rules in `modules/detection_engine.py` + incident grouping; event vocabulary in `modules/event_vocab.py`.
- New standard columns: device, resource, category, message (level read for failures).
- AI prompt now carries incidents, not raw alerts. Samples: `data/sample_logs.csv`, `data/sample_generic_logs.csv`.
