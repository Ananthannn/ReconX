"""Central settings for ReconX. Change values here, not in other modules."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
SAMPLE_DATASET = DATA_DIR / "sample_auth_logs.csv"
DATABASE_PATH = PROJECT_ROOT / "reconx_history.db"

REQUIRED_COLUMNS = ["timestamp", "username", "source_ip", "event_type", "status", "device"]

OLLAMA_BASE_URL = "http://localhost:11434"
OLLAMA_MODEL = "gemma4:e2b"

# Detection thresholds
FAILED_LOGIN_THRESHOLD = 5      # failures by one user within the window
FAILED_LOGIN_WINDOW_MIN = 10
UNFAMILIAR_IP_ATTEMPTS = 3      # attempts from a new IP within the window
UNFAMILIAR_IP_WINDOW_MIN = 5
UNUSUAL_HOURS = range(0, 6)     # 00:00-05:59 counts as unusual
