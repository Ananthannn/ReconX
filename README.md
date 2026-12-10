# ReconX 🔍
An AI-assisted **log investigation tool**: drop in any log file, deterministic Python rules find the suspicious activity, and two CrewAI crews running on a local **Ollama** model prepare the data and explain the findings. Results are shown in a Streamlit dashboard and saved to SQLite.

> Personal portfolio project, not a production SOC product.

**Python detects. The AI only explains.** Detection never uses the LLM. The UI labels AI-generated text separately, and if an agent fails you get an error, never a made-up report.

---

## 🧠 Features

- **Any Log File:** CSV, TSV, JSON/JSONL and plain-text logs (Linux syslog, Android logcat, web access logs, generic timestamped text). Drag and drop to upload.
- **Cleaned Data Download:** Get your original file back tidied (whitespace trimmed, empty markers blanked, empty rows removed) with all original columns kept.
- **Crew 1, Data Preprocessor (AI):** Reads a profile of the data, says what kind of log it is, and proposes which column holds what. Python validates every suggestion and falls back to rule-based detection.
- **8 Generic Detection Rules:** Deterministic, threshold-based, and not tied to logins. They work on users, IPs and services.
- **Incidents:** Alerts that share a user or IP and happen close together are grouped into one incident.
- **Analyst Crew (AI):** Threat Investigator, then Risk Analyst, then Security Advisor, working only from the evidence rows Python found.
- **History:** Every run is stored in SQLite and can be reopened.

---

## 🖥️ Tech Stack

- **Language:** Python 3.13
- **UI:** Streamlit
- **Data:** pandas
- **Agents:** CrewAI + Pydantic output models
- **LLM:** Ollama (`gemma4:e2b`, local, no cloud)
- **Storage:** SQLite
- **Tests:** pytest (no Ollama needed)

---

## 📸 Screenshots

All screenshots are from a real run on the 2,000-line `Linux_2k.log` (SSH/PAM authentication log) with `gemma4:e2b`.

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

---

## 📦 Project Structure

```
ReconX/
├── app.py                        # Streamlit dashboard
├── config/
│   └── settings.py               # Paths, Ollama model, detection thresholds
├── modules/
│   ├── log_processor.py          # Read, clean and reshape any log
│   ├── event_vocab.py            # Keyword categories and event sequences
│   ├── data_profile.py           # Text profile of a table for Crew 1
│   ├── preprocessing_manager.py  # Runs Crew 1, validates its column mapping
│   ├── detection_engine.py       # 8 rules + incident grouping (no AI)
│   ├── investigation_manager.py  # Runs the analyst crew
│   └── database_manager.py       # SQLite history
├── agents/
│   ├── data_preprocessor.py      # Crew 1
│   ├── threat_investigator.py    # Analyst crew, agent 1
│   ├── risk_analyst.py           # Analyst crew, agent 2
│   └── security_advisor.py       # Analyst crew, agent 3
├── data/
│   ├── sample_logs.csv           # Synthetic login-style sample
│   └── sample_generic_logs.csv   # Synthetic sample that triggers all 8 rules
├── database/
│   └── reconx.db                 # SQLite history (created on first run, not committed)
├── docs/screenshots/             # Images used in this README
├── tests/
│   ├── test_*.py                 # pytest suite
│   └── workflow/
│       └── trace_workflow.py     # Prints each step's input and output
└── requirements.txt
```

---

## 🔍 How It Works

```
log file -> read -> clean -> Crew 1 (AI) -> reshape -> 8 rules -> incidents -> analyst crew (AI) -> SQLite -> dashboard
              Python  Python   + Python check  Python    Python     Python        + evidence only
```

1. **Read.** Plain-text logs are split into fields. Syslog, logcat and web access logs have dedicated parsers; any other text log gets its timestamps found automatically. A file with no recognisable structure still loads and can be downloaded cleaned, but cannot be analyzed.
2. **Clean.** `clean_original` keeps the original columns. This is what the **Download cleaned original data** button gives you.
3. **Crew 1.** The Data Preprocessor proposes the column mapping. Python ignores invented columns, and keeps the AI's mapping only if it yields at least as many usable events as the rule-based guesser.
4. **Reshape.** `log_processor.py` outputs standard fields: `timestamp, username, source_ip, device, resource, event_type, status, category, message`. Error-class log levels count as failures.
5. **Detect.** `detection_engine.py` applies the eight rules (thresholds in `config/settings.py`). An *entity* is a user, an IP or a device/service.
6. **Group.** Alerts sharing a user or IP and close in time become one incident. Rules that cannot run (for example no resource column) say so on screen.
7. **Analyze.** The analyst crew receives only the most severe incidents, trimmed to fit a small model.
8. **Save.** The run is stored in `database/reconx.db` and shown in the history tab.

### The 8 detection rules

| # | Rule | Fires when | Severity |
|---|------|------------|----------|
| 1 | Repeated failure burst | 5+ failures involving one entity within 5 minutes | Medium |
| 2 | Unusual activity spike | An entity's (or the whole log's) events in a minute are far above its normal rate | Medium |
| 3 | Unusual source | After a baseline period, an entity uses an IP/device it never used before | Medium |
| 4 | Failure followed by success | 3+ failures in a row, then a success within 30 minutes | **High** |
| 5 | Repeated resource access | Same entity hits the same file/URL 15+ times in 5 minutes | Medium |
| 6 | Unexpected activity time | Events hours away from an entity's regular hours (needs 2+ days of history) | Medium |
| 7 | Repeated disconnection or restart | 3+ disconnects, crashes or restarts of one service/IP within 5 minutes | Medium |
| 8 | Event sequence anomaly | Chains such as denied -> privilege change -> success, or start -> crash -> start -> crash | Medium |

---

## 🛠️ Setup & Installation

Requires Python 3.13+, [uv](https://docs.astral.sh/uv/) (or pip), and [Ollama](https://ollama.com).

```bash
uv sync                      # or: python -m pip install -r requirements.txt
ollama pull gemma4:e2b       # model name is set in config/settings.py
```

To keep dependencies isolated with plain pip:

```bash
python -m venv .venv

# On Windows
.venv\Scripts\activate

# On Linux/Mac
source .venv/bin/activate

python -m pip install -r requirements.txt
```

---

## 🚀 Usage

### 1. Start Ollama
```bash
ollama serve                 # if the Ollama app is not already running
```

### 2. Run the App
```bash
uv run streamlit run app.py  # or: streamlit run app.py
```
Open the URL Streamlit prints, go to **Log Analysis**, drop in a log file and click **Analyze Logs**. A small local model can take a few minutes.

### 3. Run the Tests
```bash
uv run pytest                # or: python -m pytest
```
Tests mock the LLM, so they run without Ollama.

### 4. Trace the Data Step by Step
```bash
python tests/workflow/trace_workflow.py path/to/any.log          # no AI, fast
python tests/workflow/trace_workflow.py path/to/any.log --ai     # include both AI crews
```

---

## ⚠️ Known Limitations

- Uploads are held in memory (Streamlit default limit 200 MB). A file needs a time plus either a status or a message column.
- Failure and event-type detection uses keyword lists and log levels, so unusual wording or other languages will be missed.
- Events with no user name are grouped as `unknown@<ip>`. Syslog files have no year, so one is assumed.
- Baselines (usual source, usual hours) come from the loaded file itself, not long-term history. Rules 3 and 6 are skipped on short logs.
- Only the 10 most severe incidents (a few alerts and evidence rows each) are sent to the AI to fit a small model. Python still evaluates everything.
- Busy logs (like the 2,000-line Linux sample) can still produce dozens of incidents. Raise thresholds in `config/settings.py` if so.
- The two AI crews make a full run take a few minutes on a small local model, which can overstate conclusions. Always check claims against the evidence tables.
- Bundled samples are synthetic. No live monitoring, authentication, or automatic remediation by design.

---

## 🌐 Connect with Me

[![Instagram](https://img.shields.io/badge/Instagram-%23E4405F.svg?style=flat&logo=instagram&logoColor=white)](https://www.instagram.com/v_ananthann_?igsh=MWFlcHo5a2pvNm5yaA==)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-%230077B5.svg?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/v-anantha-krishnan-739b942a5/)
[![Email](https://img.shields.io/badge/Email-%23D14836.svg?style=flat&logo=gmail&logoColor=white)](mailto:vananthakrs@gmail.com)
[![GitHub](https://img.shields.io/badge/GitHub-%2312100E.svg?style=flat&logo=github&logoColor=white)](https://github.com/Ananthannn)

---

## 📄 License

MIT License

---

> Made with ❤️ by V Anantha Krishnan
