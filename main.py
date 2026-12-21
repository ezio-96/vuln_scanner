from __future__ import annotations

import csv
import json
import os
import platform
import queue
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import requests
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    import winreg
except ImportError as exc:
    raise SystemExit("This application must be run on Windows because it uses winreg.") from exc


APP_NAME = "Vulnerability Intelligence Scanner"
APP_VERSION = "1.0"
REQUEST_TIMEOUT = 10

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
OUTPUT_DIR = Path.home() / "VulnScannerOutput"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_LOCAL_DB = APP_DIR / "reference_db.json"
DEFAULT_REPORT_CSV = OUTPUT_DIR / "report.csv"
DEFAULT_REPORT_JSON = OUTPUT_DIR / "report.json"
DEFAULT_CHART_PIE = OUTPUT_DIR / "risk_distribution.png"
DEFAULT_CHART_BAR = OUTPUT_DIR / "risk_counts.png"
DEFAULT_CHART_COVERAGE = OUTPUT_DIR / "system_coverage.png"

DEFAULT_GITHUB_FEED_URL = "https://raw.githubusercontent.com/ezio-96/vuln-db/main/reference_db.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

IGNORE_KEYWORDS = [
    "Python 3.14",
    "Tcl/Tk",
    "pip",
    "Test Suite",
    "Documentation",
    "Development Libraries",
    "Add to Path",
    "Microsoft Visual C++",
    "Driver",
    "Runtime",
    "Update Health",
    "WebView",
    "Bootstrap",
]


def ensure_output_dir() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def is_valid_software(name: str | None) -> bool:
    if not name:
        return False
    lowered = name.lower()
    return not any(keyword.lower() in lowered for keyword in IGNORE_KEYWORDS)


def normalize_version(version: str) -> str:
    """
    Simplified major.minor normalization for thesis-friendly comparison.
    Example: 148.0.7778.168 -> 148.0
    """
    if not version or version == "Unknown":
        return "Unknown"

    try:
        parts = str(version).split(".")
        return ".".join(parts[:2]) if parts else str(version)
    except (AttributeError, TypeError, ValueError):
        return str(version)


def calculate_risk(classification: str, cve_count: int | str = 0, cvss: float | None = None) -> str:
    """
    Automatic risk scoring.

    Priority:
    1) CVSS if available
    2) CVE count fallback
    3) classification fallback
    """
    classification = (classification or "").upper().strip()

    if classification == "SAFE":
        return "LOW"

    if classification == "UNKNOWN":
        return "UNKNOWN"

    if cvss is not None:
        if cvss >= 9.0:
            return "CRITICAL"
        if cvss >= 7.0:
            return "HIGH"
        if cvss >= 4.0:
            return "MEDIUM"
        return "LOW"

    try:
        cves = int(cve_count)
    except (TypeError, ValueError):
        cves = 0

    if cves == 0:
        return "LOW"
    if cves <= 3:
        return "MEDIUM"
    if cves <= 10:
        return "HIGH"
    return "CRITICAL"


def get_os_info() -> dict[str, str]:
    info = {
        "os_name": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor() or "Unknown",
    }

    if info["os_name"] == "Windows":
        try:
            release, version, csd, ptype = platform.win32_ver()
            info.update(
                {
                    "windows_release": release or info["os_release"],
                    "windows_version": version or info["os_version"],
                    "windows_csd": csd or "",
                    "windows_ptype": ptype or "",
                }
            )
        except Exception:
            info.update(
                {
                    "windows_release": info["os_release"],
                    "windows_version": info["os_version"],
                    "windows_csd": "",
                    "windows_ptype": "",
                }
            )

    return info


def get_installed_software() -> list[dict[str, str]]:
    paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ]

    software: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for path in paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                subkey_count = winreg.QueryInfoKey(key)[0]

                for i in range(subkey_count):
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, subkey_name) as subkey:
                            try:
                                name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                            except OSError:
                                continue

                            if not is_valid_software(name):
                                continue

                            try:
                                version, _ = winreg.QueryValueEx(subkey, "DisplayVersion")
                            except OSError:
                                version = "Unknown"

                            identifier = (str(name), str(version))
                            if identifier in seen:
                                continue

                            seen.add(identifier)
                            software.append({"name": str(name), "version": str(version)})
                    except (FileNotFoundError, PermissionError, OSError):
                        continue
        except (FileNotFoundError, PermissionError, OSError):
            continue

    return software


def load_json_file(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object at the root.")
    return data


def load_local_reference_db(local_path: str | None = None) -> dict[str, Any]:
    path = Path(local_path).expanduser() if local_path else DEFAULT_LOCAL_DB
    if not path.exists():
        return {}

    try:
        return load_json_file(path)
    except (OSError, json.JSONDecodeError, ValueError):
        return {}


def load_github_reference_db(url: str) -> dict[str, Any]:
    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        data = response.json()
        return data if isinstance(data, dict) else {}
    except (requests.RequestException, ValueError):
        return {}


def query_nvd_api(software_name: str, api_key: str | None = None) -> dict[str, Any] | None:
    params = {
        "keywordSearch": software_name,
        "resultsPerPage": 20,
    }
    headers = {"User-Agent": f"{APP_NAME}/{APP_VERSION}"}
    if api_key:
        headers["apiKey"] = api_key

    try:
        response = requests.get(NVD_API_URL, params=params, headers=headers, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError):
        return None

    vulnerabilities = payload.get("vulnerabilities", [])
    if not vulnerabilities:
        return None

    highest_score = 0.0
    first_cve = vulnerabilities[0].get("cve", {}) if isinstance(vulnerabilities[0], dict) else {}
    first_id = first_cve.get("id", "N/A")

    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue

        cve = item.get("cve", {})
        metrics = cve.get("metrics", {}) if isinstance(cve, dict) else {}

        score = None
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(metric_key, [])
            if entries and isinstance(entries, list):
                entry = entries[0]
                if isinstance(entry, dict):
                    cvss_data = entry.get("cvssData", {})
                    if isinstance(cvss_data, dict):
                        score = cvss_data.get("baseScore")
                        if isinstance(score, (int, float)):
                            break

        if isinstance(score, (int, float)):
            highest_score = max(highest_score, float(score))

    cve_count = len(vulnerabilities)
    risk = calculate_risk("REVIEW", cve_count=cve_count, cvss=highest_score if highest_score > 0 else None)

    return {
        "cve_count": cve_count,
        "risk_level": risk,
        "highest_score": highest_score,
        "sample_cve": first_id,
        "source": "NVD",
    }


def compare_versions(
    installed: list[dict[str, str]],
    reference: dict[str, Any],
    mode: str,
    nvd_api_key: str | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    for app in installed:
        name = app["name"]
        version = app["version"]

        classification = "UNKNOWN"
        status = "UNKNOWN (NO REFERENCE DATA)"
        latest_version = "N/A"
        cve_count: int | str = 0
        cvss: float | None = None
        risk_level = "UNKNOWN"
        source = "none"

        ref = reference.get(name) if isinstance(reference, dict) else None

        if isinstance(ref, dict):
            latest_version = str(ref.get("latest_version", "N/A"))
            cve_count = ref.get("cve_count", 0)
            cvss_value = ref.get("highest_score", None)
            source = str(ref.get("source", "local"))

            if isinstance(cvss_value, (int, float)):
                cvss = float(cvss_value)

            installed_norm = normalize_version(version)
            latest_norm = normalize_version(latest_version)

            if installed_norm != "Unknown" and latest_norm != "Unknown":
                if installed_norm == latest_norm:
                    classification = "SAFE"
                    status = "SAFE (VERSION MATCH)"
                else:
                    classification = "OUTDATED"
                    status = "OUTDATED (VERSION MISMATCH)"
            else:
                classification = "UNKNOWN"
                status = "UNKNOWN (VERSION INCOMPLETE)"

            risk_level = calculate_risk(classification, cve_count=cve_count, cvss=cvss)

        elif mode == "3":
            nvd_info = query_nvd_api(name, api_key=nvd_api_key)
            if nvd_info:
                classification = "REVIEW"
                status = f"REVIEW (NVD FOUND {nvd_info['cve_count']} CVE(S))"
                latest_version = "NVD_LOOKUP"
                cve_count = int(nvd_info["cve_count"])
                cvss = float(nvd_info["highest_score"])
                risk_level = str(nvd_info["risk_level"])
                source = "nvd"
            else:
                classification = "UNKNOWN"
                status = "UNKNOWN (ONLINE LOOKUP FAILED OR NO MATCH)"
                risk_level = "UNKNOWN"
                cve_count = 0
                source = "nvd"

        else:
            risk_level = calculate_risk(classification, cve_count=cve_count, cvss=cvss)

        results.append(
            {
                "name": name,
                "installed": version,
                "latest": latest_version,
                "classification": classification,
                "status": status,
                "risk_level": risk_level,
                "cve_count": cve_count,
                "cvss": cvss,
                "source": source,
            }
        )

    return results


def save_report(results: list[dict[str, Any]], os_info: dict[str, str], filename: Path = DEFAULT_REPORT_CSV) -> None:
    ensure_output_dir()
    scan_time = datetime.now().isoformat(timespec="seconds")

    with filename.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Scan Time", scan_time])
        writer.writerow(["OS Name", os_info.get("os_name", "Unknown")])
        writer.writerow(["OS Release", os_info.get("os_release", "Unknown")])
        writer.writerow(["OS Version", os_info.get("os_version", "Unknown")])
        writer.writerow(["Machine", os_info.get("machine", "Unknown")])
        writer.writerow(["Processor", os_info.get("processor", "Unknown")])

        if os_info.get("os_name") == "Windows":
            writer.writerow(["Windows Release", os_info.get("windows_release", "")])
            writer.writerow(["Windows Version", os_info.get("windows_version", "")])
            writer.writerow(["Windows CSD", os_info.get("windows_csd", "")])
            writer.writerow(["Windows PTYPE", os_info.get("windows_ptype", "")])

        writer.writerow([])
        writer.writerow(
            [
                "Software",
                "Installed Version",
                "Latest Version",
                "Classification",
                "Status",
                "Risk Level",
                "CVE Count",
                "CVSS",
                "Source",
            ]
        )

        for item in results:
            writer.writerow(
                [
                    item["name"],
                    item["installed"],
                    item["latest"],
                    item["classification"],
                    item["status"],
                    item["risk_level"],
                    item["cve_count"],
                    item["cvss"] if item["cvss"] is not None else "",
                    item["source"],
                ]
            )


def save_json_report(results: list[dict[str, Any]], os_info: dict[str, str], filename: Path = DEFAULT_REPORT_JSON) -> None:
    ensure_output_dir()
    payload = {
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "os_info": os_info,
        "results": results,
    }
    with filename.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def generate_analytics(results: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(results)
    safe = sum(1 for r in results if r["classification"] == "SAFE")
    outdated = sum(1 for r in results if r["classification"] == "OUTDATED")
    review = sum(1 for r in results if r["classification"] == "REVIEW")
    unknown = sum(1 for r in results if r["classification"] == "UNKNOWN")

    return {
        "total_applications": total,
        "safe_count": safe,
        "outdated_count": outdated,
        "review_count": review,
        "unknown_count": unknown,
        "safe_percent": round((safe / total) * 100, 2) if total else 0,
        "outdated_percent": round((outdated / total) * 100, 2) if total else 0,
        "review_percent": round((review / total) * 100, 2) if total else 0,
        "unknown_percent": round((unknown / total) * 100, 2) if total else 0,
    }


def format_summary(results: list[dict[str, Any]]) -> str:
    safe = sum(1 for r in results if r["classification"] == "SAFE")
    outdated = sum(1 for r in results if r["classification"] == "OUTDATED")
    review = sum(1 for r in results if r["classification"] == "REVIEW")
    unknown = sum(1 for r in results if r["classification"] == "UNKNOWN")

    return (
        f"SAFE applications: {safe}\n"
        f"OUTDATED applications: {outdated}\n"
        f"REVIEW applications: {review}\n"
        f"UNKNOWN applications: {unknown}\n"
    )


def format_analytics(analytics: dict[str, Any]) -> str:
    return (
        f"Total Applications: {analytics['total_applications']}\n"
        f"SAFE: {analytics['safe_count']} ({analytics['safe_percent']}%)\n"
        f"OUTDATED: {analytics['outdated_count']} ({analytics['outdated_percent']}%)\n"
        f"REVIEW: {analytics['review_count']} ({analytics['review_percent']}%)\n"
        f"UNKNOWN: {analytics['unknown_count']} ({analytics['unknown_percent']}%)\n"
    )


def plot_risk_pie_chart(analytics: dict[str, Any]) -> None:
    ensure_output_dir()
    labels = ["SAFE", "OUTDATED", "REVIEW", "UNKNOWN"]
    sizes = [
        analytics["safe_count"],
        analytics["outdated_count"],
        analytics["review_count"],
        analytics["unknown_count"],
    ]
    if sum(sizes) == 0:
        return

    plt.figure(figsize=(8, 8))
    plt.pie(sizes, labels=labels, autopct="%1.1f%%", startangle=90)
    plt.title("Software Risk Distribution")
    plt.tight_layout()
    plt.savefig(DEFAULT_CHART_PIE, bbox_inches="tight")
    plt.close()


def plot_risk_bar_chart(analytics: dict[str, Any]) -> None:
    ensure_output_dir()
    labels = ["SAFE", "OUTDATED", "REVIEW", "UNKNOWN"]
    values = [
        analytics["safe_count"],
        analytics["outdated_count"],
        analytics["review_count"],
        analytics["unknown_count"],
    ]

    plt.figure(figsize=(8, 5))
    plt.bar(labels, values)
    plt.title("Risk Category Counts")
    plt.ylabel("Number of Applications")
    plt.tight_layout()
    plt.savefig(DEFAULT_CHART_BAR, bbox_inches="tight")
    plt.close()


def plot_coverage_chart(analytics: dict[str, Any]) -> None:
    ensure_output_dir()
    known = analytics["safe_count"] + analytics["outdated_count"] + analytics["review_count"]
    unknown = analytics["unknown_count"]

    labels = ["Known Classified", "Unknown / Unmapped"]
    values = [known, unknown]

    plt.figure(figsize=(8, 5))
    plt.bar(labels, values)
    plt.title("System Coverage Analysis")
    plt.ylabel("Applications")
    plt.tight_layout()
    plt.savefig(DEFAULT_CHART_COVERAGE, bbox_inches="tight")
    plt.close()


class VulnerabilityScannerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1100x760")
        self.minsize(980, 680)

        self.queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.results: list[dict[str, Any]] = []
        self.os_info: dict[str, str] = get_os_info()

        self.mode_var = tk.StringVar(value="1")
        self.local_path_var = tk.StringVar(value=str(DEFAULT_LOCAL_DB))
        self.github_url_var = tk.StringVar(value=DEFAULT_GITHUB_FEED_URL)
        self.nvd_key_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="Ready.")
        self.scan_time_var = tk.StringVar(value="Not scanned yet")

        self._build_style()
        self._build_ui()
        self._populate_system_panel()
        self.after(120, self._poll_queue)

    def _build_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("Header.TLabel", font=("Segoe UI", 18, "bold"))
        style.configure("Info.TLabel", font=("Segoe UI", 10))
        style.configure("Tiny.TLabel", font=("Segoe UI", 9))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))

    def _build_ui(self) -> None:
        header = ttk.Frame(self, padding=14)
        header.pack(fill="x")

        ttk.Label(header, text=APP_NAME, style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Hybrid local + online vulnerability intelligence scanner for thesis evaluation",
            style="Info.TLabel",
        ).pack(anchor="w", pady=(4, 0))

        top = ttk.Frame(self, padding=(14, 0, 14, 10))
        top.pack(fill="x")

        self.system_card = ttk.LabelFrame(top, text="System Overview", padding=10)
        self.system_card.pack(side="left", fill="both", expand=True, padx=(0, 8))

        self.mode_card = ttk.LabelFrame(top, text="Data Source", padding=10)
        self.mode_card.pack(side="right", fill="both", expand=True, padx=(8, 0))

        body = ttk.Frame(self, padding=(14, 0, 14, 12))
        body.pack(fill="both", expand=True)

        self.nb = ttk.Notebook(body)
        self.nb.pack(fill="both", expand=True)

        self.scan_tab = ttk.Frame(self.nb, padding=10)
        self.results_tab = ttk.Frame(self.nb, padding=10)
        self.analytics_tab = ttk.Frame(self.nb, padding=10)
        self.about_tab = ttk.Frame(self.nb, padding=10)

        self.nb.add(self.scan_tab, text="Scan")
        self.nb.add(self.results_tab, text="Results")
        self.nb.add(self.analytics_tab, text="Analytics")
        self.nb.add(self.about_tab, text="About")

        self._build_scan_tab()
        self._build_results_tab()
        self._build_analytics_tab()
        self._build_about_tab()

        footer = ttk.Frame(self, padding=(14, 0, 14, 10))
        footer.pack(fill="x", side="bottom")

        ttk.Label(footer, textvariable=self.status_var, style="Tiny.TLabel").pack(side="left")
        ttk.Label(footer, textvariable=self.scan_time_var, style="Tiny.TLabel").pack(side="right")

    def _populate_system_panel(self) -> None:
        for widget in self.system_card.winfo_children():
            widget.destroy()

        os_lines = [
            f"OS: {self.os_info.get('os_name', 'Unknown')}",
            f"Release: {self.os_info.get('os_release', 'Unknown')}",
            f"Version: {self.os_info.get('os_version', 'Unknown')}",
            f"Machine: {self.os_info.get('machine', 'Unknown')}",
            f"Processor: {self.os_info.get('processor', 'Unknown')}",
        ]

        if self.os_info.get("os_name") == "Windows":
            os_lines.append(f"Windows Release: {self.os_info.get('windows_release', '')}")
            os_lines.append(f"Windows Version: {self.os_info.get('windows_version', '')}")

        for line in os_lines:
            ttk.Label(self.system_card, text=line, style="Info.TLabel").pack(anchor="w", pady=1)

        ttk.Label(
            self.mode_card,
            text="Mode 1 = Local JSON file\nMode 2 = GitHub JSON feed\nMode 3 = Official NVD lookup",
            style="Info.TLabel",
            justify="left",
        ).pack(anchor="w")

    def _build_scan_tab(self) -> None:
        left = ttk.Frame(self.scan_tab)
        left.pack(side="left", fill="y", padx=(0, 10))

        source_box = ttk.LabelFrame(left, text="Select Mode", padding=10)
        source_box.pack(fill="x", pady=(0, 10))

        ttk.Radiobutton(
            source_box,
            text="1. Local file",
            value="1",
            variable=self.mode_var,
            command=self._sync_mode_ui,
        ).pack(anchor="w", pady=2)

        ttk.Radiobutton(
            source_box,
            text="2. GitHub feed",
            value="2",
            variable=self.mode_var,
            command=self._sync_mode_ui,
        ).pack(anchor="w", pady=2)

        ttk.Radiobutton(
            source_box,
            text="3. Official NVD",
            value="3",
            variable=self.mode_var,
            command=self._sync_mode_ui,
        ).pack(anchor="w", pady=2)

        self.run_button = ttk.Button(source_box, text="Run Scan", style="Accent.TButton", command=self._run_scan_threaded)
        self.run_button.pack(fill="x", pady=(8, 0))

        local_box = ttk.LabelFrame(left, text="Local File", padding=10)
        local_box.pack(fill="x", pady=(0, 10))

        self.local_entry = ttk.Entry(local_box, textvariable=self.local_path_var, width=45)
        self.local_entry.pack(fill="x", pady=(0, 6))

        self.browse_button = ttk.Button(local_box, text="Browse JSON", command=self._browse_local_file)
        self.browse_button.pack(anchor="w")

        github_box = ttk.LabelFrame(left, text="GitHub Feed", padding=10)
        github_box.pack(fill="x", pady=(0, 10))

        self.github_entry = ttk.Entry(github_box, textvariable=self.github_url_var, width=45)
        self.github_entry.pack(fill="x")

        nvd_box = ttk.LabelFrame(left, text="NVD Lookup", padding=10)
        nvd_box.pack(fill="x", pady=(0, 10))

        ttk.Label(nvd_box, text="API key (optional):", style="Tiny.TLabel").pack(anchor="w")
        self.nvd_key_entry = ttk.Entry(nvd_box, textvariable=self.nvd_key_var, width=45, show="•")
        self.nvd_key_entry.pack(fill="x", pady=(2, 0))

        action_box = ttk.LabelFrame(left, text="Actions", padding=10)
        action_box.pack(fill="x")

        ttk.Button(action_box, text="Open Report Folder", command=self._open_output_folder).pack(fill="x", pady=(0, 6))
        ttk.Button(action_box, text="Refresh System Info", command=self._refresh_system_info).pack(fill="x")

        right = ttk.Frame(self.scan_tab)
        right.pack(side="right", fill="both", expand=True)

        log_box = ttk.LabelFrame(right, text="Scan Log", padding=10)
        log_box.pack(fill="both", expand=True)

        self.log_text = tk.Text(log_box, wrap="word", height=18, font=("Consolas", 10))
        self.log_text.pack(side="left", fill="both", expand=True)

        log_scroll = ttk.Scrollbar(log_box, orient="vertical", command=self.log_text.yview)
        log_scroll.pack(side="right", fill="y")
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.insert("end", "Ready to scan.\n")
        self.log_text.configure(state="disabled")

        self._sync_mode_ui()

    def _build_results_tab(self) -> None:
        frame = ttk.Frame(self.results_tab)
        frame.pack(fill="both", expand=True)

        columns = ("name", "installed", "latest", "classification", "risk_level", "source")
        self.tree = ttk.Treeview(frame, columns=columns, show="headings", height=18)

        headings = {
            "name": "Software",
            "installed": "Installed",
            "latest": "Latest",
            "classification": "Class",
            "risk_level": "Risk",
            "source": "Source",
        }

        widths = {
            "name": 280,
            "installed": 140,
            "latest": 140,
            "classification": 110,
            "risk_level": 110,
            "source": 100,
        }

        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col], anchor="w")

        yscroll = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")

    def _build_analytics_tab(self) -> None:
        self.analytics_summary = tk.Text(self.analytics_tab, height=10, wrap="word", font=("Consolas", 10))
        self.analytics_summary.pack(fill="x", expand=False)
        self.analytics_summary.insert("end", "Run a scan to view analytics.\n")
        self.analytics_summary.configure(state="disabled")

        buttons = ttk.Frame(self.analytics_tab)
        buttons.pack(fill="x", pady=(10, 8))
        ttk.Button(buttons, text="Open Pie Chart", command=lambda: self._open_file(DEFAULT_CHART_PIE)).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Open Bar Chart", command=lambda: self._open_file(DEFAULT_CHART_BAR)).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Open Coverage Chart", command=lambda: self._open_file(DEFAULT_CHART_COVERAGE)).pack(side="left")

        ttk.Label(
            self.analytics_tab,
            text="Charts are generated after each scan and saved into the output folder.",
            style="Info.TLabel",
        ).pack(anchor="w", pady=(8, 0))

    def _build_about_tab(self) -> None:
        about_text = (
            f"{APP_NAME} v{APP_VERSION}\n\n"
            "This thesis prototype combines local software discovery with interchangeable intelligence sources.\n\n"
            "Mode 1 uses a local JSON file.\n"
            "Mode 2 uses a GitHub-hosted JSON feed.\n"
            "Mode 3 queries the official NVD service.\n\n"
            "OS information is collected locally and always available, even without internet access.\n"
            "If a lookup cannot be completed, the scanner reports the state as unknown rather than failing."
        )
        ttk.Label(self.about_tab, text=about_text, justify="left", wraplength=900, style="Info.TLabel").pack(anchor="nw")

    def _sync_mode_ui(self) -> None:
        mode = self.mode_var.get()
        state_local = "normal" if mode == "1" else "disabled"
        state_github = "normal" if mode == "2" else "disabled"
        state_nvd = "normal" if mode == "3" else "disabled"

        self.local_entry.configure(state=state_local)
        self.browse_button.configure(state=state_local)
        self.github_entry.configure(state=state_github)
        self.nvd_key_entry.configure(state=state_nvd)

    def _browse_local_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select local reference JSON",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if path:
            self.local_path_var.set(path)

    def _open_output_folder(self) -> None:
        ensure_output_dir()
        try:
            os.startfile(str(OUTPUT_DIR))  # type: ignore[attr-defined]
        except Exception:
            messagebox.showinfo("Output folder", f"Files are saved in: {OUTPUT_DIR.resolve()}")

    def _open_file(self, path: Path) -> None:
        if not path.exists():
            messagebox.showwarning("File missing", f"{path} does not exist yet. Run a scan first.")
            return
        try:
            os.startfile(str(path))  # type: ignore[attr-defined]
        except Exception:
            messagebox.showinfo("File path", str(path.resolve()))

    def _refresh_system_info(self) -> None:
        self.os_info = get_os_info()
        self._populate_system_panel()
        self._append_log("System information refreshed.\n")

    def _append_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _set_summary_text(self, text: str) -> None:
        self.analytics_summary.configure(state="normal")
        self.analytics_summary.delete("1.0", "end")
        self.analytics_summary.insert("end", text)
        self.analytics_summary.configure(state="disabled")

    def _clear_results(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

    def _populate_results(self, results: list[dict[str, Any]]) -> None:
        self._clear_results()
        for item in results:
            self.tree.insert(
                "",
                "end",
                values=(
                    item["name"],
                    item["installed"],
                    item["latest"],
                    item["classification"],
                    item["risk_level"],
                    item["source"],
                ),
            )

    def _run_scan_threaded(self) -> None:
        threading.Thread(target=self._run_scan, daemon=True).start()

    def _run_scan(self) -> None:
        self.queue.put(("status", "Scanning installed software..."))

        try:
            installed = get_installed_software()
            if not installed:
                self.queue.put(("log", "No installed software records were found.\n"))

            mode = self.mode_var.get()
            self.queue.put(("log", f"Mode selected: {mode}\n"))

            if mode == "1":
                reference = load_local_reference_db(self.local_path_var.get())
                self.queue.put(("log", f"Loaded local reference file: {self.local_path_var.get()}\n"))
            elif mode == "2":
                reference = load_github_reference_db(self.github_url_var.get())
                self.queue.put(("log", f"Loaded GitHub feed: {self.github_url_var.get()}\n"))
            else:
                reference = {}
                self.queue.put(("log", "Official NVD mode selected. Individual software items are queried online.\n"))

            api_key = self.nvd_key_var.get().strip() or None
            results = compare_versions(installed, reference, mode=mode, nvd_api_key=api_key)
            analytics = generate_analytics(results)

            save_report(results, self.os_info)
            save_json_report(results, self.os_info)
            plot_risk_pie_chart(analytics)
            plot_risk_bar_chart(analytics)
            plot_coverage_chart(analytics)

            self.queue.put(("results", results))
            self.queue.put(("summary", format_summary(results)))
            self.queue.put(("analytics", format_analytics(analytics)))
            self.queue.put(("scan_time", datetime.now().isoformat(timespec="seconds")))
            self.queue.put(("status", "Scan completed successfully."))
            self.queue.put(("log", f"Reports saved to {OUTPUT_DIR.resolve()}\n"))

        except Exception as exc:
            self.queue.put(("status", "Scan failed."))
            self.queue.put(("log", f"Error: {exc}\n"))
            self.queue.put(("error", str(exc)))

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "status":
                    self.status_var.set(str(payload))
                elif kind == "log":
                    self._append_log(str(payload))
                elif kind == "results":
                    self.results = payload
                    self._populate_results(self.results)
                elif kind == "summary":
                    self._set_summary_text(str(payload))
                elif kind == "analytics":
                    self._append_log("\nAnalytics\n")
                    self._append_log(str(payload))
                elif kind == "scan_time":
                    self.scan_time_var.set(f"Last scan: {payload}")
                elif kind == "error":
                    messagebox.showerror("Scan error", str(payload))
        except queue.Empty:
            pass
        finally:
            self.after(120, self._poll_queue)


def run_console_mode() -> None:
    ensure_output_dir()
    print(f"\n=== {APP_NAME} ===\n")
    print("Running in console mode because Tkinter GUI could not be started.\n")

    os_info = get_os_info()
    installed = get_installed_software()

    print("Select Database Mode:")
    print("1 - Local Database")
    print("2 - GitHub Database")
    print("3 - Official NVD Database")
    mode = input("\nEnter choice: ").strip()

    if mode == "1":
        reference = load_local_reference_db()
    elif mode == "2":
        reference = load_github_reference_db(DEFAULT_GITHUB_FEED_URL)
    elif mode == "3":
        reference = {}
    else:
        print("Invalid mode selected.")
        return

    results = compare_versions(installed, reference, mode=mode)
    analytics = generate_analytics(results)

    print("\nVULNERABILITY RISK REPORT\n")
    for r in results:
        print(f"{r['name']} | {r['installed']} -> {r['status']} | Risk: {r['risk_level']}")

    print("\nSUMMARY\n")
    print(format_summary(results))
    print("\nANALYTICS SUMMARY\n")
    print(format_analytics(analytics))

    save_report(results, os_info)
    save_json_report(results, os_info)
    plot_risk_pie_chart(analytics)
    plot_risk_bar_chart(analytics)
    plot_coverage_chart(analytics)

    print(f"Report saved to {DEFAULT_REPORT_CSV}")


def main() -> None:
    ensure_output_dir()
    try:
        app = VulnerabilityScannerApp()
        app.mainloop()
    except tk.TclError:
        run_console_mode()


if __name__ == "__main__":
    main()
