import time
import json
from pathlib import Path

HEARTBEAT_FILE = Path(__file__).resolve().parent / "data" / "heartbeat.json"
HEARTBEAT_INTERVAL = 2
HEARTBEAT_TIMEOUT = 10

def update_heartbeat():
    temporary = HEARTBEAT_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps({"timestamp": time.time()}))
    temporary.chmod(0o644)
    temporary.replace(HEARTBEAT_FILE)

def get_health():
    try:
        age = time.time() - json.loads(HEARTBEAT_FILE.read_text())["timestamp"]
        return {"detector_online": 0 <= age <= HEARTBEAT_TIMEOUT,
                "heartbeat_age": round(age, 2)}
    except (OSError, ValueError, KeyError, TypeError):
        return {"detector_online": False, "heartbeat_age": None}
