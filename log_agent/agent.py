import win32evtlog
import win32evtlogutil
import requests
import hashlib
import time
import threading
import json
import os
import tempfile
from datetime import datetime

# ------------------ CONFIG ------------------
BACKEND_URL = "http://127.0.0.1:5000/api/log-event"
SYSTEM_ID = "win-system-01"
POLL_INTERVAL = 5
LOG_TYPES = ["System", "Application"]

SEQ_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../security/last_seq_hash.json")
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../security/agent_log.txt")

last_record_number = {}
last_seq_hash = {}

# --- Benign sources for Normal classification ---
BENIGN_SOURCES = [
    "TPM",
    "Microsoft-Windows-IsolatedUserMode",
    "Software Protection Platform Service",
    "Edge",
    "Chrome",
    "Netwtw14",
]

# ------------------ HELPERS ------------------
def log_to_file(msg):
    ts = f"{datetime.now()} - {msg}"
    print(ts)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(ts + "\n")
    except:
        pass

def load_seq_hash():
    global last_seq_hash
    if os.path.exists(SEQ_FILE):
        try:
            with open(SEQ_FILE, "r", encoding="utf-8") as f:
                last_seq_hash = json.load(f)
        except:
            last_seq_hash = {}
    else:
        last_seq_hash = {}

def save_seq_hash():
    try:
        dirn = os.path.dirname(os.path.abspath(SEQ_FILE)) or "."
        with tempfile.NamedTemporaryFile("w", delete=False, dir=dirn, encoding="utf-8") as tf:
            json.dump(last_seq_hash, tf, indent=2)
            tmpname = tf.name
        os.replace(tmpname, SEQ_FILE)
    except Exception as e:
        log_to_file(f"[ERROR] Failed to save seq_hash: {e}")

def compute_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def canonicalize_event(seq_no, time_generated, eventid, level, source_name, message):
    fields = [
        str(seq_no),
        str(time_generated or ""),
        str(eventid or ""),
        str(level or ""),
        str(source_name or ""),
        str(message or "")
    ]
    return "||".join(fields)

def send_to_backend(event_data: dict):
    try:
        r = requests.post(BACKEND_URL, json=event_data, timeout=5)
        if r.status_code in (200, 201):
            log_to_file(f"[OK] Sent event {event_data.get('filename')} seq={event_data.get('seq_no')}")
            return True
        else:
            log_to_file(f"[ERR] Backend rejected event {r.status_code}: {r.text}")
            return False
    except Exception as e:
        log_to_file(f"[ERR] Failed to send: {e}")
        return False

# ------------------ LOG MONITORING ------------------
EVENT_TYPE_MAP = {1:"Error", 2:"Warning", 4:"Information", 8:"AuditSuccess", 16:"AuditFailure"}

def monitor_event_log(log_type="System", server="localhost"):
    log_to_file(f"[INFO] Monitoring {log_type}...")
    try:
        hand = win32evtlog.OpenEventLog(server, log_type)
    except Exception as e:
        log_to_file(f"[FATAL] Could not open log {log_type}: {e}")
        return

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    last_record = last_record_number.get(log_type, 0)
    seq_no = int(last_seq_hash.get(log_type, {}).get("seq_no", 0))
    prev_hash = last_seq_hash.get(log_type, {}).get("last_hash", "")

    while True:
        try:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if not events:
                time.sleep(POLL_INTERVAL)
                continue

            new_max_record = last_record
            for event in reversed(events):
                record_num = getattr(event, "RecordNumber", 0)
                if record_num <= last_record:
                    continue

                next_seq = seq_no + 1
                eventid = int(getattr(event, "EventID", 0)) & 0xFFFF
                level = EVENT_TYPE_MAP.get(getattr(event, "EventType", 0), str(getattr(event, "EventType", "")))
                source_name = getattr(event, "SourceName", "") or ""
                time_generated = str(getattr(event, "TimeGenerated", ""))
                try:
                    message = win32evtlogutil.SafeFormatMessage(event, hand)
                except:
                    message = ""

                # --- Canonicalize + hash (for tamper detection) ---
                payload = canonicalize_event(next_seq, time_generated, eventid, level, source_name, message)
                hash_value = compute_hash((prev_hash or "") + payload)

                # --- Normal / Suspicious classification ---
                if source_name in BENIGN_SOURCES:
                    class_label = "Normal"
                    log_to_file(f"[INFO] Normal event skipped backend: {source_name}_{record_num}")
                else:
                    class_label = "Suspicious"
                    event_data = {
                        "seq_no": next_seq,
                        "eventid": eventid,
                        "level": level,
                        "time_generated": time_generated,
                        "source_name": source_name,
                        "message": message,
                        "hash": hash_value,
                        "prev_hash": prev_hash or "",
                        "filename": f"{source_name}_{record_num}",
                        "system_id": SYSTEM_ID,
                        "user_id": 1,
                        "status": class_label
                    }
                    if send_to_backend(event_data):
                        seq_no = next_seq
                        prev_hash = hash_value
                        new_max_record = max(new_max_record, record_num)

            if new_max_record:
                last_record = new_max_record
                last_record_number[log_type] = last_record
            last_seq_hash[log_type] = {"seq_no": seq_no, "last_hash": prev_hash or ""}
            save_seq_hash()
            time.sleep(POLL_INTERVAL)

        except Exception as e:
            log_to_file(f"[ERROR] {log_type} loop failed: {e}")
            time.sleep(POLL_INTERVAL)

# ------------------ ENTRY ------------------
def start_multi_log_monitoring():
    threads = []
    for log_type in LOG_TYPES:
        t = threading.Thread(target=monitor_event_log, args=(log_type,), daemon=True)
        t.start()
        threads.append(t)
    log_to_file(f"[INFO] Monitoring: {', '.join(LOG_TYPES)}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log_to_file("[INFO] Stopping agent...")

if __name__ == "__main__":
    log_to_file("=== Agent started ===")
    load_seq_hash()
    start_multi_log_monitoring()  