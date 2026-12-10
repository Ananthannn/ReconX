# ReconX

A small AI-assisted log investigation tool (personal portfolio project, not a production SOC product).

Python rules detect suspicious activity in any log file (CSV, JSON or plain-text logs). Two CrewAI crews (four agents) running on a local Ollama model prepare the data and then investigate the findings, and a Streamlit dashboard shows the results. History is stored in SQLite.

**Python detects. The AI only explains.** Detection is deterministic and never uses the LLM. The UI labels AI-generated text separately, and if an agent fails you get an error, never a made-up report.

## How it works

1. Drag and drop any log file (CSV, TSV, JSON/JSON Lines, or plain-text logs) onto the Log Analysis tab, or pick a bundled one, then click **Analyze Logs**.
2. **Reading the file.** Plain-text logs are split into fields: Linux syslog, Android logcat and web-server access logs have dedicated parsers; any other text log gets its timestamps found automatically (ISO, month/day/year, etc.) with the rest of each line kept as `Content`. A file with no recognisable structure still loads (line number plus text) and can be downloaded cleaned, but cannot be analyzed.
3. **Cleaning the original.** `clean_original` tidies the data but keeps its original columns: whitespace trimmed, empty markers (`-`, `N/A`, `null`) blanked, fully empty rows removed. This is what the **Download cleaned original data** button gives you, for data teams who need the file in its own shape.
4. **Crew 1: Data Preprocessor (AI).** Reads a profile of the cleaned data, says what kind of log it is, and proposes which column holds what. Python checks every suggestion: invented columns are ignored, and the AI's mapping is kept only if it yields at least as many usable events as the rule-based guesser. If the AI is down, rule-based detection is used.
5. `modules/log_processor.py` reshapes the cleaned data into standard fields: timestamp, username, source_ip, device (process/service/host), resource (file/URL/endpoint), event_type, status (failed/success/info), category and message. It reads missing fields from a free-text message column, treats error-class log levels as failures, and labels each event's kind (`modules/event_vocab.py`). This reshaped table is for the analysts, not for download.
6. `modules/detection_engine.py` applies eight generic, deterministic rules (thresholds in `config/settings.py`). **No AI is used for detection.** An "entity" is a user, an IP or a device/service:
   1. **Repeated failure burst**: 5+ failures involving one entity within 5 minutes.
   2. **Unusual activity spike**: an entity's (or the whole log's) events in a minute far above its normal rate.
   3. **Unusual source**: after a baseline period, an entity uses an IP/device it never used before.
   4. **Failure followed by success** (High): 3+ failures in a row, then a success within 30 minutes.
   5. **Repeated resource access**: the same entity hits the same file/URL 15+ times in 5 minutes.
   6. **Unexpected activity time**: events hours away from an entity's regular hours (needs 2+ days of history).
   7. **Repeated disconnection or restart**: 3+ disconnects, crashes or restarts of one service/IP within 5 minutes.
   8. **Event sequence anomaly**: built-in chains such as denied -> privilege change -> success, or start -> crash -> start -> crash.
   Alerts that share a user or IP and happen close together are grouped into **incidents** (one story, several rules). Rules that cannot be evaluated (for example no resource column) say so on screen instead of staying silent.
7. **Analyst crew (AI).** Threat Investigator, Risk Analyst and Security Advisor run in sequence on the most severe incidents (trimmed to fit a small model) plus the dataset description from crew 1.
8. The investigation is saved to `database/reconx.db` and shown in the history tab.

## Screenshots

All screenshots below are from a real run on the 2,000-line `Linux_2k.log` (SSH/PAM authentication log) with `gemma4:e2b`.

**1. Drag and drop any log file, then click Analyze Logs**

![Upload](docs/screenshots/01-upload.png)

**2. Crew 1 and the analyst crew run (a few minutes on a small local model)**

![Analyzing](docs/screenshots/02-analyzing.png)

**3. Cleaned original data is downloadable; the analyst-ready table is the reshaped version.** The blue note shows Python overriding the AI's column choices because they gave fewer usable events.

![Cleaned and reshaped](docs/screenshots/03-cleaned-and-reshaped.png)

**4. Python rules found 104 alerts, grouped into 64 incidents**

![Incidents](docs/screenshots/04-incidents.png)

**5. Each incident expands to its alerts and the exact evidence rows**

![Incident evidence](docs/screenshots/05-incident-evidence.png)

**6. AI-generated investigation (labelled as AI, to be verified against the evidence)**

![AI results](docs/screenshots/06-ai-results.png)

**7. Every run is saved to SQLite and can be reopened**

![History](docs/screenshots/07-history.png)

**8. Dashboard totals**

![Dashboard](docs/screenshots/08-dashboard.png)

## Project layout

```
app.py                      Streamlit dashboard
config/settings.py          paths, Ollama model, detection thresholds
data/                       synthetic samples: sample_logs.csv (login-style), sample_generic_logs.csv (all 8 rules)
modules/                    log_processor, event_vocab, detection_engine, preprocessing_manager,
                            investigation_manager, database_manager, data_profile
agents/                     data_preprocessor, threat_investigator, risk_analyst, security_advisor
                            (each with its Pydantic output model)
database/reconx.db          SQLite history (created on first run, not committed)
tests/                      pytest suite (no Ollama needed)
docs/screenshots/           images used in this README
tests/workflow/             trace_workflow.py: prints each step's input and output for any log file
```

## Setup

Requires Python 3.13+, [uv](https://docs.astral.sh/uv/) (or pip), and [Ollama](https://ollama.com).

```bash
uv sync                      # or: pip install -r requirements.txt
ollama pull gemma4:e2b       # model name is set in config/settings.py
```

## Run

```bash
ollama serve                 # if the Ollama app is not already running
uv run streamlit run app.py  # or: streamlit run app.py
```

Open the URL Streamlit prints, go to **Log Analysis**, and click **Analyze Logs**. A small local model can take a few minutes.

## Test

```bash
uv run pytest                # or: python -m pytest
```

Tests mock the LLM, so they run without Ollama.

To see how data changes at every step (add `--ai` to include the AI crews):

```bash
python tests/workflow/trace_workflow.py path/to/any.log
```

## Known limitations

- Uploads are held in memory (Streamlit default limit 200 MB; very large files will be slow). Works with any CSV that has a time and either a status or a message column; it cannot read files with neither. Failure and event-type detection uses keyword lists and log levels, so unusual wording or other languages will be missed.
- Events with no user name are grouped as `unknown@<ip>`. Syslog files have no year, so one is assumed.
- The two AI crews make a full run take a few minutes on a small local model.
- Only the 10 most severe incidents (a few alerts and evidence rows each) are sent to the AI to fit a small model; Python still evaluates everything.
- The bundled samples are synthetic: `sample_logs.csv` (login-style) and `sample_generic_logs.csv` (exercises all eight rules). Baselines (usual source, usual hours) come from the loaded file itself, not long-term history.
- One real incident can raise several alerts; they are grouped into incidents, but busy logs (e.g. the 2,000-line Linux sample) can still produce dozens. Raise thresholds in `config/settings.py` if so.
- A small local model can overstate conclusions. Always check its claims against the evidence tables.
- No live monitoring, authentication, or automatic remediation by design.
