# FileGuard — Static Threat & Risk Inspection Engine

**FileGuard** is a lightweight, stateless static file threat analyzer built in Python.

It inspects untrusted files for potential malware or phishing indicators **without executing them**. FileGuard analyzes file contents using security heuristics and produces a transparent, explainable threat score from **0 to 100** with supporting evidence and a plain-language next step.

## Features

* On-device browser scan (default) so file bytes never leave the computer
* Optional in-memory server scan with a 12 MB cap, rate limits, and no disk storage
* SHA-256 hashing plus optional hash-only lookup against MalwareBazaar (never uploads the file)
* Shannon entropy analysis (skips naturally compressed formats)
* Magic-byte detection for PE, ELF, PDF, ZIP, OLE, LNK, OneNote, ISO, images, RAR, and 7z
* 22 weighted security indicators per scan
* Modern phishing formats: HTML smuggling, SVG script, LNK shortcuts, ISO/IMG, OneNote, encrypted ZIPs
* Recursive ZIP inspection up to 6 levels and 128 members per upload
* Zip-slip, zip-bomb ratio, nested archives, macros, and PE header sanity checks
* PDF FlateDecode streams are inflated, with a size cap, before JavaScript and launch-action checks
* EICAR test-file recognition
* Explainable 0–100 scoring, coverage stats, and “what you should do” guidance
* JSON report download from the results page, and the same report from the command line
* Web dashboard and command-line interface

## Privacy

On-device mode runs the same heuristics in your browser with JSZip. Files are not written to disk on the server. Hash reputation sends only a SHA-256 string.

## Why Entropy Matters

Shannon entropy measures how random or unpredictable a file's binary data is on a scale from **0 to 8 bits per byte**.

Malware authors may use packing, encryption, or obfuscation to hide malicious code from traditional signature-based detection. These techniques can make file contents appear highly random, resulting in higher entropy.

FileGuard uses high entropy as a **heuristic**, not proof of malware. Naturally compressed formats (ZIP, PNG, JPEG, GIF, RAR, 7z, ISO) are excluded from this rule so legitimate archives and images are not penalized for expected randomness.

## Project Structure

```text
fileguard/
├── app.py                 # Flask server, CLI, rate limits, hash lookup
├── engine.py              # Static analysis and risk scoring engine
├── static/local-engine.js # On-device scan engine
├── generate_test_files.py
├── test_app.py
├── requirements.txt
├── vercel.json
└── templates/
    └── index.html
```

## How It Works

```text
User File
    │
    ├── On-device (default) → static/local-engine.js
    ├── Web upload → POST /api/scan (in-memory only)
    └── CLI → python app.py scan <file>
                        │
                        ▼
              22 static heuristics
                        │
                        ▼
     Score + guidance + evidence + stats
```

## Getting Started

### Prerequisites

* Python 3.8+
* Git

### Installation
```text
git clone https://github.com/kaorishio15/fileguard.git
cd fileguard

python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running Locally

Start the Flask application: python app.py

Then open: http://127.0.0.1:5000

## Command-Line Usage
```text
python app.py scan test_files/urgent_invoice.pdf.exe
python app.py scan test_files/urgent_invoice.pdf.exe --json
python app.py scan test_files/urgent_invoice.pdf.exe -o report.json
```

`--json` prints the report on stdout. `-o` writes that same JSON to a file. The web **Download JSON** button saves this report too. `privacy.scan_mode` is `cli`, `local`, or `server` depending on where the scan ran. The file bytes are not included.

## Testing
```text
pytest -v
```

## Disclaimer

FileGuard is a **static heuristic analysis tool**. A high risk score does not guarantee that a file is malicious, and a low risk score does not guarantee that a file is safe.

It should be used as an additional security inspection tool rather than a replacement for antivirus software, endpoint protection, or professional malware analysis.
