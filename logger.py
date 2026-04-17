"""
utils/logger.py
===============
Centralized logging module for the ransomware detection system.
Provides structured, leveled logging to both file and console.
"""

import logging
import os
from datetime import datetime

# Ensure logs directory exists
ROOT    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(ROOT, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

LOG_FILE = os.path.join(LOG_DIR, "logs.txt")


def get_logger(name: str = "RansomwareDetector") -> logging.Logger:
    """
    Create and return a configured logger instance.

    Args:
        name: Logger name (usually module name)

    Returns:
        Configured Logger object
    """
    logger = logging.getLogger(name)

    # Avoid adding duplicate handlers if logger already configured
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    # ---------- File Handler ----------
    file_handler = logging.FileHandler(LOG_FILE, mode="a", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(file_formatter)

    # ---------- Console Handler ----------
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_formatter = logging.Formatter(
        fmt="[%(asctime)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    console_handler.setFormatter(console_formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


def log_alert(message: str, level: str = "HIGH") -> None:
    """
    Log a security alert with prominent formatting.

    Args:
        message: Alert message
        level: Threat level string (LOW/MEDIUM/HIGH)
    """
    logger = get_logger("ALERT")
    separator = "=" * 60
    alert_msg = f"\n{separator}\n🚨 THREAT LEVEL [{level}]: {message}\n{separator}"
    logger.warning(alert_msg)


def get_log_contents() -> str:
    """Read and return entire log file contents."""
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return "No logs found."


def clear_logs() -> None:
    """Clear the log file."""
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write(f"Logs cleared at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
