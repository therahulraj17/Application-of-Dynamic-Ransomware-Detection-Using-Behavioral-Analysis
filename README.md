# 🛡 Dynamic Ransomware Detection System
### Behavioral Analysis · Machine Learning · Real-Time Monitoring

---

## Overview

A **production-level ransomware detection system** that monitors live system
behavior using ML instead of file signatures. It tracks CPU, memory, disk I/O,
and file-system activity in real time, extracts 14 behavioral features, and
classifies activity as **normal** or **ransomware-like** using a trained
RandomForest model.

> ⚠️ **Safety Notice:** This project uses only safe simulation logic.
> No real ransomware code is included. Process termination is **simulated**
> (logged, not executed). The detection is based on behavioral patterns and
> synthetic training data.

---

## 🗂️ Project Structure

```
ransomware_detector/
│
├── main.py                      # Entry point (CLI + GUI launcher)
│
├── models/
│   └── ransomware_model.pkl     # Pre-trained RandomForest pipeline
│
├── src/
│   ├── train_model.py           # Model training + all visualisation plots
│   ├── model_analysis.py        # SHAP, threshold analysis, post-training plots
│   ├── realtime_detector.py     # Core detection engine (multithreaded)
│   └── report_generator.py      # PDF + text incident report generator
│
├── utils/
│   ├── feature_extractor.py     # Real-time feature extraction (14 features)
│   └── logger.py                # Structured logging (file + console)
│
├── gui/
│   └── gui_detector_pyqt.py     # Full desktop GUI (PyQt6 + matplotlib)
│
├── data/
│   ├── raw_data.csv             # Synthetic dataset (3 000 samples)
│   └── processed_data.csv       # Pre-processed training data
│
├── logs/
│   └── logs.txt                 # Timestamped detection logs
│
├── reports/                     # Saved plots + generated PDF/text reports
│   ├── 01_class_distribution.png
│   ├── 02_feature_distributions.png
│   ├── 03_correlation_matrix.png
│   ├── 04_confusion_matrix.png
│   ├── 05_roc_curve.png
│   ├── 06_precision_recall_curve.png
│   ├── 07_feature_importance.png
│   ├── 08_cross_validation.png
│   ├── 09_learning_curve.png
│   ├── 10_shap_summary.png      # SHAP explainability (requires shap)
│   ├── 11_shap_bar.png
│   ├── 12_threshold_analysis.png
│   ├── 13_confidence_distribution.png
│   └── model_summary.txt
│
├── generated_reports/           # User session reports (named PDF/text output)
│
├── requirements.txt
└── README.md
```

---

## 🚀 Quick Start

### 1. Create and Activate Virtual Environment (Windows PowerShell)

```bash
py -m venv venv
.\venv\Scripts\Activate.ps1
```

### 2. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 3. Run Everything (Recommended)

```bash
python main.py
```

This will:
1. Train the ML model (skipped if `models/ransomware_model.pkl` already exists)
2. Generate all 13 visualisation plots + model summary
3. Launch the full desktop GUI
4. Full system scan (installed system drive) runs to completion by default
5. Auto-generates a named report in `generated_reports/`

---

## ⚙️ CLI Options

| Command | Description |
|---|---|
| `python main.py` | Train (if needed) → analysis → launch GUI |
| `python main.py --train` | Retrain model + regenerate all plots |
| `python main.py --gui` | Launch GUI only (model must exist) |
| `python main.py --analyze` | SHAP + threshold + confidence analysis |
| `python main.py --detect` | Headless CLI detection (30 s) |
| `python main.py --detect --full-scan` | Run one full system scan on the installed system drive |
| `python main.py --detect --full-scan --auto-report --report-name scan1` | Full system scan + auto named report |
| `python main.py --detect --full-scan --scan-file-limit 50000` | Test full-scan with optional file cap |
| `python main.py --detect --duration 60` | Headless detection for 60 s |
| `python main.py --detect --duration 20 --interval 1.0` | Faster 1-second detection cycles |
| `python main.py --detect --duration 20 --simulate` | Safe ransomware-like simulation + detection demo |
| `python main.py --detect --duration 20 --simulate --stop-on-detect --auto-report --report-name run1` | Stop on first detection + auto named report |
| `python main.py --detect --duration 20 --terminate` | Enable real termination of suspicious processes on HIGH threat |
| `python main.py --report` | Generate a sample incident report |

Note: In normal environments, ransomware alerts may remain at zero unless ransomware-like behavior occurs (mass modify/rename/delete bursts).
Use `--simulate` to verify end-to-end detection safely.

---

## 🧠 Machine Learning

### Algorithm

- **RandomForestClassifier** (200 trees, max depth 15) inside a `sklearn.Pipeline`
  with `StandardScaler` preprocessing
- Trained on **3 000 synthetic samples** (2 000 normal + 1 000 ransomware)
- Serialised with `joblib` to `models/ransomware_model.pkl`

### Feature Vector (14 features)

| # | Feature | Description |
|---|---|---|
| 0 | `cpu_percent` | Smoothed (rolling 5-sample) CPU usage % |
| 1 | `mem_percent` | Memory usage % |
| 2 | `disk_read_rate` | Log-scaled disk read bytes/sec |
| 3 | `disk_write_rate` | Log-scaled disk write bytes/sec |
| 4 | `file_created_count` | File create events per cycle |
| 5 | `file_modified_count` | File modify events per cycle |
| 6 | `file_deleted_count` | File delete events per cycle |
| 7 | `file_renamed_count` | File rename events per cycle |
| 8 | `total_file_events` | Sum of all 4 file event types |
| 9 | `process_count` | Total running processes |
| 10 | `high_cpu_processes` | Processes with CPU > 70 % |
| 11 | `total_open_files` | Open file handles across all processes |
| 12 | `suspicious_processes` | Non-whitelisted processes with CPU > 50 % |
| 13 | `write_to_read_ratio` | Disk write vs read rate ratio |

### Top Ransomware Indicators

1. **`file_renamed_count`** — mass file renaming (`.doc` → `.doc.encrypted`)
2. **`write_to_read_ratio`** — heavy sequential writes (encryption output)
3. **`file_deleted_count`** — originals deleted after encryption
4. **`file_modified_count`** — files overwritten with ciphertext
5. **`total_file_events`** — sheer volume of simultaneous file activity

### Model Performance (on synthetic data)

```
Accuracy  : 1.0000
F1 Score  : 1.0000
ROC-AUC   : 1.0000
CV Mean   : 1.0000 ± 0.0000
```

> *Perfect scores reflect clearly separated synthetic classes.*
> *Real-world performance will vary — re-train on real telemetry for production use.*

---

## 🖥️ GUI Features

| Panel | Description |
|---|---|
| **Controls** | Start / Stop detection, Generate Report, Clear Logs |
| **Run Flow** | Full system scan on installed system drive by default; optional timed realtime mode; auto-report + custom report name |
| **Response Controls** | Stop on first detection, interactive process-termination prompt, optional automatic real termination |
| **Threat Level** | Live LOW / MEDIUM / HIGH indicator with animated colour bar |
| **Session Stats** | Cycle count, alert count, file events, ML confidence |
| **Live System** | Animated CPU / Memory / Disk progress bars |
| **Dashboard Tab** | Live line charts: CPU, Memory, Disk + combined overlay (last 60 cycles) |
| **File Events Tab** | Bar chart of file events per cycle with 50-event threshold line |
| **ML Analysis Tab** | Confidence score scatter plot with decision boundary at 0.5 |
| **Logs Tab** | Scrollable log viewer with Refresh + Clear |
| **Alerts Panel** | Right-side feed of all ransomware detections |
| **Alert Popup** | Automatic `messagebox` popup on HIGH threat events |
| **Data & ML Lab** | Upload CSV + generate bar/line/scatter/heatmap/treemap-style charts; run Train/Analysis from app |

In GUI, `Full system scan (installed system drive)` is enabled by default, so you do not need to enter run time.
Run duration is only used when you switch to timed realtime monitoring mode.

---

## 📊 Visualisations Generated

| File | Content |
|---|---|
| `01_class_distribution.png` | Bar + pie chart of dataset class balance |
| `02_feature_distributions.png` | Histogram overlay: Normal vs Ransomware per feature |
| `03_correlation_matrix.png` | Full feature correlation heatmap |
| `04_confusion_matrix.png` | Test-set confusion matrix |
| `05_roc_curve.png` | ROC curve with AUC score |
| `06_precision_recall_curve.png` | Precision-Recall curve |
| `07_feature_importance.png` | Horizontal bar chart of RF feature importances |
| `08_cross_validation.png` | 5-fold CV accuracy per fold |
| `09_learning_curve.png` | Train vs validation accuracy vs dataset size |
| `10_shap_summary.png` | SHAP beeswarm plot — per-sample feature contributions |
| `11_shap_bar.png` | SHAP mean \|SHAP\| importance bar chart |
| `12_threshold_analysis.png` | Precision / Recall / F1 across decision thresholds |
| `13_confidence_distribution.png` | Confidence histogram split by true class |

---

## 🔒 Response System

When a **HIGH** threat is detected the response system activates:

1. **Process Scanner** — iterates all running processes via `psutil`
2. **Suspicious Flag** — identifies non-whitelisted processes with CPU > 80 %
3. **Interactive Kill Prompt** — asks whether suspicious processes should be terminated when a threat is found
4. **File Activity Block** — triggers a simulated block when file events > 50/cycle

### Process Whitelist (always protected)

```
system, init, systemd, kthreadd, svchost.exe, csrss.exe, lsass.exe,
winlogon.exe, wininit.exe, explorer.exe, services.exe, bash, sh,
sshd, cron, dbus-daemon, python, python3  (and all PID ≤ 4)
```

---

## 🔧 Configuration

Tune these constants directly in the source files:

| File | Constant | Default | Description |
|---|---|---|---|
| `src/realtime_detector.py` | `DETECTION_INTERVAL` | `3.0` s | Seconds between ML predictions |
| `src/realtime_detector.py` | `FILE_EVENT_THRESHOLD` | `50` | Events/cycle to trigger response |
| `src/realtime_detector.py` | `HIGH_CPU_THRESHOLD` | `80` % | CPU % to flag a process |
| `utils/feature_extractor.py` | `_WINDOW_SIZE` | `5` | Rolling average window (samples) |
| `gui/gui_detector_pyqt.py` | Dashboard rolling history | `60` | Data points in rolling charts |

---

## 📁 Using Your Own Model / Data

1. Place your pre-trained `.pkl` at `models/ransomware_model.pkl`
2. Place data at `data/raw_data.csv` and `data/processed_data.csv`
3. Ensure your data has the same 14 feature columns as `FEATURE_NAMES`
4. Run `python main.py --analyze` to regenerate all visualisation plots
5. Run `python main.py --gui` to launch the dashboard

### Windows Note (if `python` is not found)

If PowerShell says `Python was not found`, run Python directly from the venv:

```bash
.\venv\Scripts\python.exe main.py
```

---

## 📦 Dependencies

| Package | Purpose |
|---|---|
| `psutil` | CPU, memory, disk, process monitoring |
| `watchdog` | File-system event monitoring |
| `scikit-learn` | RandomForest + Pipeline + metrics |
| `joblib` | Model serialisation / deserialisation |
| `numpy` | Numerical feature processing |
| `pandas` | Dataset handling |
| `matplotlib` | Embedded GUI charts + all training plots |
| `seaborn` | Heatmaps and styled statistical plots |
| `Pillow` | Image handling |
| `reportlab` | PDF incident report generation |
| `shap` | Explainable AI (SHAP values) — optional |

---

## 🧰 Desktop Build (Windows)

This project is a desktop Python app (PyQt6). Build a standalone desktop executable:

```bash
python -m pip install pyinstaller
pyinstaller --noconfirm --onefile --windowed --name ransomware_detector main.py
```

Output binary:

```bash
dist\ransomware_detector.exe
```

---

## 📄 License

This project is for **educational and research purposes only**.
Do not use this system to circumvent or interfere with legitimate security software.
