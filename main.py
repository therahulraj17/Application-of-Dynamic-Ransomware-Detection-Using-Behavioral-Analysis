"""
main.py
========
Entry point for the Dynamic Ransomware Detection System.

Usage:
    python main.py              # Train (if needed) → run analysis → launch GUI
    python main.py --train      # Train model + generate all analysis plots
    python main.py --gui        # Launch GUI (model must already exist)
    python main.py --analyze    # SHAP + threshold + confidence analysis
    python main.py --detect     # Headless CLI detection (30 s by default)
    python main.py --detect --duration 60
    python main.py --report     # Generate a sample incident report
"""

import os
import sys
import argparse
import tempfile
import threading
import shutil
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

# Create package __init__ stubs so Python treats subdirs as packages
for pkg_dir in ("src", "utils", "gui", "models", "logs", "reports", "data"):
    pkg_path = os.path.join(ROOT, pkg_dir)
    os.makedirs(pkg_path, exist_ok=True)
    init = os.path.join(pkg_path, "__init__.py")
    if not os.path.exists(init):
        open(init, "w").close()

from utils.logger import get_logger

logger     = get_logger("Main")
MODEL_PATH = os.path.join(ROOT, "models", "ransomware_model.pkl")


# ── Pipeline helpers ──────────────────────────────────────────────────────────

def ensure_model_trained() -> bool:
    """Check if trained model exists; train it if not."""
    if not os.path.exists(MODEL_PATH):
        logger.info("No trained model found. Training now...")
        return run_training()
    logger.info(f"Trained model found: {MODEL_PATH}")
    return True


def run_training() -> bool:
    """Train the ransomware detection model."""
    try:
        from src.train_model import train
        metrics = train()
        logger.info("Training complete.")
        logger.info(f"Metrics: {metrics}")
        return True
    except Exception as exc:
        logger.error(f"Training failed: {exc}")
        return False


def run_analysis():
    """Run post-training model analysis (SHAP, threshold plots, summary)."""
    try:
        from src.train_model import train
        from src.model_analysis import run_full_analysis
        if not os.path.exists(MODEL_PATH):
            logger.info("Training model before analysis...")
            metrics = train()
        else:
            metrics = None
        run_full_analysis(metrics)
    except Exception as exc:
        logger.error(f"Analysis failed: {exc}")


def run_gui():
    """Launch the desktop GUI application."""
    try:
        from gui.gui_detector_pyqt import launch_gui
        logger.info("Launching GUI...")
        launch_gui()
    except ImportError as exc:
        logger.error(f"GUI dependencies missing: {exc}")
        print("Install GUI dependencies: pip install -r requirements.txt")
    except Exception as exc:
        logger.error(f"GUI failed to start: {exc}")
        raise


def _run_safe_ransomware_simulation(sim_dir: str, duration: int = 20) -> None:
    """
    Generate ransomware-like file activity in a sandbox folder.
    Safe: only touches temporary files created by this function.
    """
    import time
    from pathlib import Path

    start = time.time()
    base = Path(sim_dir)
    base.mkdir(parents=True, exist_ok=True)

    # Seed baseline files
    for i in range(80):
        p = base / f"doc_{i:03d}.txt"
        p.write_text("normal content\n", encoding="utf-8")

    idx = 0
    while time.time() - start < duration:
        for i in range(80):
            src = base / f"doc_{i:03d}.txt"
            if not src.exists():
                continue

            # Heavy write + rename pattern to mimic encryption workflow.
            try:
                src.write_text("encrypted payload " + ("X" * 512), encoding="utf-8")
            except (FileNotFoundError, PermissionError):
                continue
            dst = base / f"doc_{i:03d}.txt.encrypted"
            try:
                if dst.exists():
                    dst.unlink(missing_ok=True)
                src.rename(dst)
            except (FileNotFoundError, FileExistsError, PermissionError):
                continue

            # Recreate original filename to keep event stream continuous.
            try:
                src.write_text(f"regen {idx}\n", encoding="utf-8")
            except PermissionError:
                continue

        # Periodic delete/recreate burst
        for j in range(10):
            p = base / f"tmp_{idx:05d}_{j}.tmp"
            p.write_text("burst\n", encoding="utf-8")
            p.unlink(missing_ok=True)

        idx += 1
        time.sleep(0.4)


def run_headless_detection(
    duration: int = 30,
    simulate: bool = False,
    interval: float = 3.0,
    scan_once: bool = False,
    stop_on_detection: bool = False,
    enable_real_termination: bool = False,
    auto_report: bool = False,
    report_name: str | None = None,
):
    """
    Run detection in CLI mode for `duration` seconds.
    Useful for servers or automated testing.
    """
    import time
    from src.realtime_detector import RealTimeDetector
    from src.report_generator import generate_pdf_report, generate_text_report

    print(f"\n{'='*55}")
    print("  Ransomware Detector – Headless Mode")
    print(f"  Duration: {duration} seconds")
    print(f"{'='*55}\n")

    results = []
    first_cycle_event = threading.Event()

    def on_prediction(r):
        status = "🚨 RANSOMWARE" if r["is_ransomware"] else "✅ NORMAL"
        print(
            f"[{r['timestamp']}] {status} | "
            f"CPU={r['cpu_percent']:.1f}% "
            f"MEM={r['mem_percent']:.1f}% "
            f"FileEvents={r['total_file_events']} "
            f"Confidence={r['confidence']:.1%} "
            f"Threat={r['threat_level']}"
        )
        results.append(r)
        first_cycle_event.set()

    def on_alert(r):
        print(f"\n{'!'*55}")
        print(f"  🚨 ALERT: {r['threat_level']} THREAT DETECTED")
        print(f"  Confidence: {r['confidence']:.1%}")
        print(f"{'!'*55}\n")

    watch_path = os.path.expanduser("~")
    simulator_thread = None

    if simulate:
        watch_path = tempfile.mkdtemp(prefix="ransomware_sim_")
        print(f"Simulation mode ON. Watching sandbox: {watch_path}")

    detector = RealTimeDetector(
        on_prediction=on_prediction,
        on_alert=on_alert,
        watch_path=watch_path,
        interval=interval,
        stop_on_detection=stop_on_detection,
        enable_real_termination=enable_real_termination,
    )

    if not detector.start():
        print(
            "ERROR: Could not start detector. "
            "Train the model first: python main.py --train"
        )
        return

    try:
        if simulate:
            simulator_thread = threading.Thread(
                target=_run_safe_ransomware_simulation,
                args=(watch_path, max(5, duration - 1)),
                daemon=True,
                name="SafeRansomwareSimulator",
            )
            simulator_thread.start()

        if scan_once:
            max_wait = max(6.0, interval + 5.0)
            first_cycle_event.wait(timeout=max_wait)
        else:
            time.sleep(duration)
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
    finally:
        detector.stop()
        if simulate:
            shutil.rmtree(watch_path, ignore_errors=True)

    print(f"\n{'='*55}")
    print(f"  Detection complete. Total cycles: {len(results)}")
    ransomware_cycles = sum(1 for r in results if r["is_ransomware"])
    print(f"  Ransomware cycles: {ransomware_cycles}")
    print(f"{'='*55}\n")

    if auto_report and results:
        end = datetime.now()
        session_data = {
            "start_time": results[0]["timestamp"],
            "end_time": end.strftime("%Y-%m-%d %H:%M:%S"),
            "duration_seconds": duration,
            "total_cycles": len(results),
            "alert_count": ransomware_cycles,
            "max_threat_level": (
                "HIGH" if any(r.get("threat_level") == "HIGH" for r in results)
                else "MEDIUM" if any(r.get("threat_level") == "MEDIUM" for r in results)
                else "LOW"
            ),
            "avg_cpu": sum(r.get("cpu_percent", 0.0) for r in results) / len(results),
            "avg_mem": sum(r.get("mem_percent", 0.0) for r in results) / len(results),
            "peak_file_events": max(r.get("total_file_events", 0) for r in results),
            "alerts": [r for r in results if r.get("is_ransomware")],
            "killed_processes": [
                kp for r in results for kp in r.get("killed_processes", [])
            ],
        }

        try:
            report_path = generate_pdf_report(session_data, report_name=report_name)
            print(f"Generated report: {report_path}")
        except Exception as exc:
            print(f"PDF report failed ({exc}), generating text report...")
            report_path = generate_text_report(session_data, report_name=report_name)
            print(f"Generated report: {report_path}")


def run_full_system_scan_mode(
    auto_report: bool = False,
    report_name: str | None = None,
    enable_real_termination: bool = False,
    file_limit: int = 0,
):
    """Run one whole-system scan across accessible drives."""
    from src.realtime_detector import run_full_system_scan
    from src.report_generator import generate_pdf_report, generate_text_report

    print(f"\n{'='*55}")
    print("  Full System Scan Mode")
    print("  Scope: Installed system drive")
    print(f"{'='*55}\n")

    def on_progress(p):
        print(
            f"[SCAN] dirs={p['dirs_scanned']} files={p['files_scanned']} "
            f"suspicious={p['suspicious_files']} root={p['current_root']}"
        )

    result = run_full_system_scan(
        on_progress=on_progress,
        enable_real_termination=enable_real_termination,
        file_limit=max(0, int(file_limit)),
    )

    summary = result.get("scan_summary", {})
    print(
        f"Scan complete | files={summary.get('files_scanned', 0)} "
        f"dirs={summary.get('dirs_scanned', 0)} "
        f"suspicious={summary.get('suspicious_files', 0)} "
        f"threat={result.get('threat_level', 'LOW')} "
        f"confidence={result.get('confidence', 0.0):.1%}"
    )

    if auto_report:
        session_data = {
            "start_time": result.get("timestamp", ""),
            "end_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "duration_seconds": summary.get("elapsed_seconds", 0.0),
            "total_cycles": 1,
            "alert_count": int(result.get("is_ransomware", False)),
            "max_threat_level": result.get("threat_level", "LOW"),
            "avg_cpu": result.get("cpu_percent", 0.0),
            "avg_mem": result.get("mem_percent", 0.0),
            "peak_file_events": result.get("total_file_events", 0),
            "alerts": [result] if result.get("is_ransomware") else [],
            "killed_processes": result.get("killed_processes", []),
        }
        try:
            report_path = generate_pdf_report(session_data, report_name=report_name)
            print(f"Generated report: {report_path}")
        except Exception as exc:
            print(f"PDF report failed ({exc}), generating text report...")
            report_path = generate_text_report(session_data, report_name=report_name)
            print(f"Generated report: {report_path}")


def run_sample_report():
    """Generate a sample report with dummy data for demo purposes."""
    from src.report_generator import generate_pdf_report, generate_text_report

    sample_data = {
        "start_time":         "2025-01-01 10:00:00",
        "end_time":           "2025-01-01 10:05:00",
        "duration_seconds":   300,
        "total_cycles":       100,
        "alert_count":        3,
        "max_threat_level":   "HIGH",
        "avg_cpu":            72.4,
        "avg_mem":            65.1,
        "peak_file_events":   87,
        "alerts": [
            {"timestamp": "2025-01-01 10:01:12", "confidence": 0.91,
             "threat_level": "HIGH",   "total_file_events": 87},
            {"timestamp": "2025-01-01 10:02:40", "confidence": 0.78,
             "threat_level": "MEDIUM", "total_file_events": 62},
            {"timestamp": "2025-01-01 10:04:55", "confidence": 0.88,
             "threat_level": "HIGH",   "total_file_events": 74},
        ],
        "killed_processes": [(12345, "suspicious.exe", 92.1)],
    }

    print("Generating sample PDF report...")
    try:
        path = generate_pdf_report(sample_data)
        print(f"PDF report: {path}")
    except Exception as exc:
        print(f"PDF failed ({exc}), generating text report...")
        path = generate_text_report(sample_data)
        print(f"Text report: {path}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Dynamic Ransomware Detection System",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--train",    action="store_true",
                        help="Train the ML model")
    parser.add_argument("--gui",      action="store_true",
                        help="Launch GUI only")
    parser.add_argument("--analyze",  action="store_true",
                        help="Run model analysis")
    parser.add_argument("--detect",   action="store_true",
                        help="Headless CLI detection")
    parser.add_argument("--report",   action="store_true",
                        help="Generate sample report")
    parser.add_argument("--simulate", action="store_true",
                        help="Headless mode: generate safe ransomware-like activity for demo/testing")
    parser.add_argument("--duration", type=int, default=30,
                        help="Headless detection duration in seconds (default: 30)")
    parser.add_argument("--interval", type=float, default=3.0,
                        help="Detection interval in seconds (default: 3.0)")
    parser.add_argument("--scan-once", action="store_true",
                        help="Run one full detection cycle and stop")
    parser.add_argument("--full-scan", action="store_true",
                        help="Run one full system filesystem scan (all accessible drives)")
    parser.add_argument("--scan-file-limit", type=int, default=0,
                        help="Optional file cap for full-scan mode (0 = no limit)")
    parser.add_argument("--stop-on-detect", action="store_true",
                        help="Stop detection immediately when ransomware is detected")
    parser.add_argument("--terminate", action="store_true",
                        help="Enable real termination of suspicious processes on HIGH threat")
    parser.add_argument("--auto-report", action="store_true",
                        help="Generate report automatically after headless detection completes")
    parser.add_argument("--report-name", type=str, default=None,
                        help="Base name for generated report file")
    args = parser.parse_args()

    print("\n" + "=" * 55)
    print("  [SHIELD] Dynamic Ransomware Detection System")
    print("=" * 55)

    if args.train:
        run_training()
        run_analysis()

    elif args.gui:
        if not ensure_model_trained():
            sys.exit(1)
        run_gui()

    elif args.analyze:
        run_analysis()

    elif args.detect:
        if not ensure_model_trained():
            sys.exit(1)
        if args.full_scan:
            run_full_system_scan_mode(
                auto_report=args.auto_report,
                report_name=args.report_name,
                enable_real_termination=args.terminate,
                file_limit=args.scan_file_limit,
            )
        else:
            run_headless_detection(
                duration=args.duration,
                simulate=args.simulate,
                interval=max(0.5, args.interval),
                scan_once=args.scan_once,
                stop_on_detection=args.stop_on_detect,
                enable_real_termination=args.terminate,
                auto_report=args.auto_report,
                report_name=args.report_name,
            )

    elif args.report:
        run_sample_report()

    else:
        # Default: train if needed → analysis → GUI
        if not ensure_model_trained():
            sys.exit(1)
        run_analysis()
        run_gui()


if __name__ == "__main__":
    main()
