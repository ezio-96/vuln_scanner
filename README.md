# Vulnerability Intelligence Scanner

A lightweight Windows desktop tool that lists the applications installed on a machine, compares their versions against a reference database, and shows a simple risk level for each one. Built in Python with a Tkinter GUI as an undergraduate dissertation project (B.Sc. Cyber and Computer Security).

> **Status: prototype.** It is meant for learning and small-scale checks, not as a replacement for professional vulnerability management tools. See [Limitations](#limitations).

## What it does

1. **Discovers installed software** by reading the Windows registry (`HKLM\...\Uninstall` and the 32-bit `WOW6432Node` equivalent), skipping common runtimes, drivers and helper packages.
2. **Loads reference data** from one of three sources:
   - **Mode 1 – Local JSON file:** works offline.
   - **Mode 2 – GitHub JSON feed:** a database hosted on GitHub that can be updated without changing the program.
   - **Mode 3 – Official NVD lookup:** queries the [NVD REST API](https://nvd.nist.gov/developers/vulnerabilities) by software name and returns CVE counts and CVSS scores (optional API key).
3. **Compares versions** (simplified `major.minor`) and classifies each application as `SAFE`, `OUTDATED`, `REVIEW` or `UNKNOWN`.
4. **Assigns a risk level** (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) from CVSS if available, otherwise from the CVE count.
5. **Reports results** in the GUI, as CSV and JSON files, and as three Matplotlib charts (risk distribution, category counts, coverage).

Scanning runs in a background thread, so the interface stays responsive. If the GUI cannot start, a console mode runs the same scan.

## Screenshots
![Scan tab](screenshots/scan-tab.png)
![Results tab](screenshots/result-tab.png)


## Requirements

- Windows (the tool uses the `winreg` module)
- Python 3.x with Tkinter (included in the standard Windows installer). Developed and built with Python 3.14.

```
pip install -r requirements.txt
```

## Run

```
python main.py
```

Reports and charts are saved to `%USERPROFILE%\VulnScannerOutput\` (`report.csv`, `report.json`, `risk_distribution.png`, `risk_counts.png`, `system_coverage.png`).

A standalone `.exe` built with PyInstaller can be downloaded from the **Releases** page.

## Reference database format

Modes 1 and 2 expect a JSON object whose keys are the **exact application display names** as shown in Windows "Installed apps":

```json
{
  "Example Application": {
    "latest_version": "2.5.0",
    "cve_count": 3,
    "highest_score": 7.5,
    "source": "example"
  }
}
```

`reference_db.json` in this repository is only a **format example**. Its entries are placeholders, not real vulnerability data.

## Limitations

- **Version comparison is simplified.** Only the first two version parts are compared, so patch-level differences are missed. Any difference from the reference version is labelled `OUTDATED`, even if the installed version is newer.
- **Exact-name matching.** Local and GitHub modes look up applications by their exact display name, so many applications will show as `UNKNOWN` unless the database uses the same names.
- **Reference data must be maintained.** Results are only as good as the database; a `SAFE` result means "matches the reference", not "free of vulnerabilities".
- **NVD mode is a keyword search.** Results can include unrelated products, only the first 20 results are used, and requests are rate limited without an API key. It cannot determine the latest version, so results are marked `REVIEW`.
- **Risk levels are indicative.** They use CVSS or CVE counts only and ignore exploit activity, exposure and business impact.
- **Registry coverage.** Only `HKEY_LOCAL_MACHINE` uninstall entries are read; per-user installs, portable apps and some package-manager installs may not appear.
- **Single machine, no history.** There is no multi-endpoint support or comparison between scans.

## Possible improvements

Full version parsing (older / equal / newer), fuzzy product matching or CPE identifiers, per-user registry scanning, automated database updates, scan history, and unit tests.

## Disclaimer

This is an educational prototype. Use it only on systems you own or are authorised to assess.

## License

MIT – see [LICENSE](LICENSE).
