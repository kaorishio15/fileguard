import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from engine import MAX_UPLOAD_BYTES, SECURITY_INDICATORS, analyze_file

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

RATE_LIMIT_REQUESTS = 20
RATE_LIMIT_WINDOW_SECONDS = 60
HASH_RE = re.compile(r"^[a-fA-F0-9]{64}$")
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"

_rate_hits = defaultdict(deque)


def _client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _rate_limited():
    ip = _client_ip()
    now = time.time()
    bucket = _rate_hits[ip]
    while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_REQUESTS:
        return True
    bucket.append(now)
    return False


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    return jsonify({
        "error": f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit. Use on-device scan for larger local files, or split the archive.",
    }), 413


@app.route("/")
def index():
    return render_template(
        "index.html",
        max_upload_bytes=MAX_UPLOAD_BYTES,
        indicator_count=len(SECURITY_INDICATORS),
    )


@app.route("/api/scan", methods=["POST"])
def scan_api():
    if _rate_limited():
        return jsonify({"error": "Too many scans from this address. Wait a minute and try again."}), 429

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    uploaded = request.files["file"]
    if not uploaded.filename:
        return jsonify({"error": "Empty filename"}), 400

    file_bytes = uploaded.read(MAX_UPLOAD_BYTES + 1)
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        return jsonify({
            "error": f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.",
        }), 413

    report = analyze_file(file_bytes, uploaded.filename, scan_mode="server")
    return jsonify(report)


@app.route("/api/hash-lookup", methods=["POST"])
def hash_lookup():
    if _rate_limited():
        return jsonify({"error": "Too many requests from this address. Wait a minute and try again."}), 429

    payload = request.get_json(silent=True) or {}
    sha256 = str(payload.get("sha256", "")).strip().lower()
    if not HASH_RE.fullmatch(sha256):
        return jsonify({"error": "Provide a 64-character SHA-256 hash. File bytes are never sent."}), 400

    body = f"query=get_info&hash={sha256}".encode("ascii")
    req = urllib.request.Request(
        MALWAREBAZAAR_URL,
        data=body,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "FileGuard/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            raw = json.loads(response.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
        return jsonify({
            "sha256": sha256,
            "known_malware": None,
            "source": "MalwareBazaar",
            "status": "unavailable",
            "detail": "Hash reputation service could not be reached. Only the hash was sent; file bytes stayed local.",
        }), 200

    status = raw.get("query_status")
    if status == "ok":
        data = raw.get("data") or [{}]
        first = data[0] if data else {}
        return jsonify({
            "sha256": sha256,
            "known_malware": True,
            "source": "MalwareBazaar",
            "status": "found",
            "signature": first.get("signature") or first.get("file_type") or "listed",
            "detail": "This hash is listed in MalwareBazaar. Treat the file as malicious. Only the hash was sent.",
        })

    return jsonify({
        "sha256": sha256,
        "known_malware": False,
        "source": "MalwareBazaar",
        "status": "not_found",
        "detail": "Hash not listed in MalwareBazaar. That does not prove the file is safe. Only the hash was sent.",
    })


def render_report_json(report: dict) -> str:
    """JSON text for the web download and the CLI. Same key order, same indent."""
    return json.dumps(report, indent=2) + "\n"


def _print_scan_summary(report: dict) -> None:
    stats = report.get("stats", {})
    guidance = report.get("guidance", {})
    print("\n--- FileGuard Analysis ---")
    print(f"File:       {report['filename']}")
    print(f"SHA-256:    {report['sha256']}")
    print(f"Type:       {report['detected_type']}")
    print(f"Entropy:    {report['entropy']}/8.0")
    print(f"Risk Score: {report['risk_score']} / 100 ({report['severity']})")
    print(
        f"Stats:      {stats.get('indicators_evaluated', 0)} rules evaluated | "
        f"{stats.get('files_inspected', 1)} files inspected | "
        f"{stats.get('archive_members_scanned', 0)} archive members | "
        f"depth {stats.get('max_archive_depth', 0)} | "
        f"{stats.get('elapsed_ms', 0)} ms"
    )
    print(f"Next step:  {guidance.get('next_step', '')}")
    print(f"Indicators: {len(report['indicators'])}")
    for ind in report["indicators"]:
        print(f"  - [{ind['rule']}] (+{ind['points']} pts): {ind['evidence']}")


def _write_report(report: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_report_json(report))


def scan_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python app.py scan",
        description="Inspect a file. --json and -o emit the same report the web UI downloads.",
    )
    parser.add_argument("filepath", help="Path to the file to inspect")
    parser.add_argument("--json", action="store_true", help="Print the JSON report on stdout")
    parser.add_argument("-o", "--output", metavar="PATH", help="Write the JSON report to this file")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.filepath):
        print(f"File not found: {args.filepath}", file=sys.stderr)
        return 1

    try:
        with open(args.filepath, "rb") as handle:
            report = analyze_file(handle.read(), args.filepath, scan_mode="cli")
    except OSError as exc:
        print(f"Could not read file: {exc}", file=sys.stderr)
        return 1

    if args.output:
        try:
            _write_report(report, args.output)
        except OSError as exc:
            print(f"Could not write report: {exc}", file=sys.stderr)
            return 1

    if args.json:
        sys.stdout.write(render_report_json(report))
    else:
        _print_scan_summary(report)
        if args.output:
            print(f"Report:     {args.output}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        raise SystemExit(scan_cli(sys.argv[2:]))
    app.run(port=5000, debug=True)
