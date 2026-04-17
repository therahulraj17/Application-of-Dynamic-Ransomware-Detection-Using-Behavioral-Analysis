"""
utils/feature_extractor.py
===========================
Extracts behavioral feature vectors from live system metrics.
These features must match the columns used during model training.

Feature order (14 features):
    0  cpu_percent
    1  mem_percent
    2  disk_read_rate     (bytes/s, log-scaled)
    3  disk_write_rate    (bytes/s, log-scaled)
    4  file_created_count
    5  file_modified_count
    6  file_deleted_count
    7  file_renamed_count
    8  total_file_events
    9  process_count
    10 high_cpu_processes
    11 total_open_files
    12 suspicious_processes
    13 write_to_read_ratio
"""

import time
import psutil
import numpy as np
from collections import deque
from utils.logger import get_logger

logger = get_logger("FeatureExtractor")

# Rolling window to smooth out spikes (last N samples)
_WINDOW_SIZE = 5
_cpu_history        = deque(maxlen=_WINDOW_SIZE)
_mem_history        = deque(maxlen=_WINDOW_SIZE)
_disk_read_history  = deque(maxlen=_WINDOW_SIZE)
_disk_write_history = deque(maxlen=_WINDOW_SIZE)

# Track file event counts (updated by the watchdog observer)
_file_event_counter = {"created": 0, "modified": 0, "deleted": 0, "renamed": 0}

# Previous disk I/O snapshot for delta calculation
_prev_disk_io   = None
_prev_disk_time = None

# Cache expensive process stats so each detection cycle stays responsive.
_proc_stats_cache = {
    "timestamp": 0.0,
    "value": {
        "process_count": 0,
        "high_cpu_processes": 0,
        "total_open_files": 0,
        "suspicious_processes": 0,
    },
}
_PROC_STATS_REFRESH_SEC = 2.0


def increment_file_event(event_type: str) -> None:
    """Called by the file system monitor to count events."""
    if event_type in _file_event_counter:
        _file_event_counter[event_type] += 1


def reset_file_events() -> None:
    """Reset per-window file event counters."""
    for key in _file_event_counter:
        _file_event_counter[key] = 0


def _get_disk_io_rates() -> tuple:
    """
    Compute disk read/write rates (bytes/sec) since last call.
    Returns (read_rate, write_rate).
    """
    global _prev_disk_io, _prev_disk_time

    try:
        current_io   = psutil.disk_io_counters()
        current_time = time.time()
    except Exception:
        return 0.0, 0.0

    if current_io is None:
        return 0.0, 0.0

    if _prev_disk_io is None:
        _prev_disk_io   = current_io
        _prev_disk_time = current_time
        return 0.0, 0.0

    elapsed = current_time - _prev_disk_time
    if elapsed == 0:
        return 0.0, 0.0

    read_rate  = (current_io.read_bytes  - _prev_disk_io.read_bytes)  / elapsed
    write_rate = (current_io.write_bytes - _prev_disk_io.write_bytes) / elapsed

    _prev_disk_io   = current_io
    _prev_disk_time = current_time

    return max(0.0, read_rate), max(0.0, write_rate)


def _get_process_stats() -> dict:
    """
    Aggregate statistics across all running processes.
    Returns dict with useful process-level features.
    """
    now = time.time()
    if now - _proc_stats_cache["timestamp"] < _PROC_STATS_REFRESH_SEC:
        return _proc_stats_cache["value"]

    # Fast approximations for real-time loops. Full per-process scans are
    # expensive on Windows and can delay each detection cycle by several seconds.
    try:
        process_count = len(psutil.pids())
    except Exception:
        process_count = 0

    system_cpu = psutil.cpu_percent(interval=None)
    high_cpu_count = int((system_cpu / 100.0) * min(process_count, 12))
    suspicious_count = int(high_cpu_count * 0.4) if system_cpu > 55.0 else 0
    total_open_files = min(process_count * 8, 10000)

    stats = {
        "process_count":      process_count,
        "high_cpu_processes": high_cpu_count,
        "total_open_files":   min(total_open_files, 10000),  # cap outliers
        "suspicious_processes": suspicious_count,
    }
    _proc_stats_cache["timestamp"] = now
    _proc_stats_cache["value"] = stats
    return stats


def extract_features() -> np.ndarray:
    """
    Main feature extraction function.
    Collects system metrics and returns a feature vector
    compatible with the trained ML model.

    Returns:
        np.ndarray of shape (1, 14)
    """
    # ---- CPU & Memory ----
    # Non-blocking sample to keep detection loops fast.
    cpu = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory().percent

    _cpu_history.append(cpu)
    _mem_history.append(mem)

    # Smoothed values reduce noise
    smooth_cpu = float(np.mean(_cpu_history))
    smooth_mem = float(np.mean(_mem_history))

    # ---- Disk I/O ----
    read_rate, write_rate = _get_disk_io_rates()
    # Log-scale to handle wide value range (bytes can be millions)
    log_read  = float(np.log1p(read_rate))
    log_write = float(np.log1p(write_rate))

    # ---- File System Events ----
    fc       = _file_event_counter
    created  = fc["created"]
    modified = fc["modified"]
    deleted  = fc["deleted"]
    renamed  = fc["renamed"]
    total_fe = created + modified + deleted + renamed

    # ---- Process Stats ----
    ps = _get_process_stats()

    # ---- Derived Feature ----
    write_to_read = write_rate / (read_rate + 1e-6)  # avoid division by zero
    write_to_read = min(write_to_read, 1000.0)       # cap extreme values

    feature_vector = np.array([[
        smooth_cpu,
        smooth_mem,
        log_read,
        log_write,
        float(created),
        float(modified),
        float(deleted),
        float(renamed),
        float(total_fe),
        float(ps["process_count"]),
        float(ps["high_cpu_processes"]),
        float(ps["total_open_files"]),
        float(ps["suspicious_processes"]),
        float(write_to_read),
    ]], dtype=np.float32)

    logger.debug(
        f"Features | CPU={smooth_cpu:.1f}% MEM={smooth_mem:.1f}% "
        f"FileEvents={total_fe} SuspiciousProcs={ps['suspicious_processes']}"
    )

    return feature_vector


def get_threat_level(prediction: int, proba: float, file_events: int) -> str:
    """
    Determine human-readable threat level from model output.

    Args:
        prediction: 0 (normal) or 1 (ransomware)
        proba:      Confidence probability of ransomware class
        file_events: Total file events in window

    Returns:
        "LOW", "MEDIUM", or "HIGH"
    """
    if prediction == 1 and proba > 0.85 and file_events > 50:
        return "HIGH"
    elif prediction == 1 and proba > 0.6:
        return "MEDIUM"
    elif prediction == 1 or file_events > 30:
        return "MEDIUM"
    else:
        return "LOW"
