"""Central settings for ReconX. Change values here, not in other modules."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
SAMPLE_DATASET = DATA_DIR / "sample_logs.csv"
DATABASE_PATH = PROJECT_ROOT / "database" / "reconx.db"

REQUIRED_COLUMNS = ["timestamp", "username", "source_ip", "event_type", "status", "device"]

OLLAMA_BASE_URL = "http://localhost:11434"
OLLAMA_MODEL = "gemma4:e2b"

# Detection thresholds (generic rules)
FAILURE_BURST_COUNT = 5            # rule 1: failures involving one entity...
FAILURE_BURST_WINDOW_MIN = 5       # ...within this many minutes
SPIKE_BIN_MIN = 1                  # rule 2: events are counted per bin of this many minutes
SPIKE_MIN_EVENTS = 20              # a bin must also exceed this floor
SPIKE_MAD_K = 6                    # ...and median + K * MAD of the entity's normal bins
SPIKE_MIN_ACTIVE_BINS = 10         # need this much history to know what "normal" is
BASELINE_FRACTION = 0.3            # rule 3: the first 30% of the time span defines "normal sources"
MIN_BASELINE_EVENTS = 5            # an entity needs this many baseline events to have a baseline
FAILURES_BEFORE_SUCCESS = 3        # rule 4: failures in a row, then a success...
SUCCESS_AFTER_FAILURE_WINDOW_MIN = 30  # ...within this many minutes of the first failure
RESOURCE_ACCESS_COUNT = 15         # rule 5: same entity + same resource this many times...
RESOURCE_ACCESS_WINDOW_MIN = 5     # ...within this many minutes
MIN_EVENTS_FOR_ACTIVITY_PATTERN = 20  # rule 6: an entity needs this many events...
MIN_DAYS_FOR_ACTIVITY_PATTERN = 2     # ...over at least this many calendar days
ACTIVE_HOUR_SHARE = 0.05           # an hour is "regular" for an entity if it holds this share of its events
OFF_HOURS_DISTANCE = 3             # an event is unusual if it is this many hours away from every regular hour
RESTART_COUNT = 3                  # rule 7: disconnects/crashes/restarts...
RESTART_WINDOW_MIN = 5             # ...within this many minutes
INCIDENT_GAP_MIN = 10              # alerts closer than this and sharing a user/IP form one incident
MAX_ALERTS_PER_RULE = 50
MAX_EVIDENCE_ROWS_STORED = 200

# Syslog-style files have no year; only the order and gaps between events matter.
ASSUMED_YEAR = 2000

# Keep the AI prompt small enough for a local model
MAX_INCIDENTS_FOR_AI = 10
MAX_EVIDENCE_ROWS_FOR_AI = 3
MAX_ALERTS_PER_INCIDENT_FOR_AI = 4
