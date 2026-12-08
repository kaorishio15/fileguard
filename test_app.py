import io
import json
import os
import subprocess
import sys
import zipfile
import zlib
import pytest
from app import app, render_report_json, scan_cli
from engine import (
    EICAR_SIGNATURE,
    LNK_MAGIC,
    MAX_ARCHIVE_MEMBERS,
    MAX_UPLOAD_BYTES,
    ONENOTE_MAGIC,
    REPORT_VERSION,
    SECURITY_INDICATORS,
    analyze_file,
    calculate_entropy,
)

ROOT = os.path.dirname(os.path.abspath(__file__))


def test_calculate_entropy_zero_and_uniform():
    assert calculate_entropy(b"") == 0.0
    assert calculate_entropy(b"AAAAAAA") == 0.0


def test_analyze_clean_file():
    content = b"Hello world! This is a benign text file."
    result = analyze_file(content, "document.txt")

    assert result["filename"] == "document.txt"
    assert result["report_version"] == REPORT_VERSION
    assert result["generated_at"].endswith("Z")
    assert result["privacy"]["scan_mode"] == "server"
    assert result["privacy"]["bytes_leave_device"] is True
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    assert len(result["indicators"]) == 0
    assert result["stats"]["indicators_evaluated"] == len(SECURITY_INDICATORS)
    assert result["guidance"]["next_step"]
    assert result["stats"]["files_inspected"] == 1
    assert result["stats"]["elapsed_ms"] >= 0


def test_security_indicator_catalog_covers_resume_scope():
    assert len(SECURITY_INDICATORS) >= 22
    assert MAX_ARCHIVE_MEMBERS >= 100
    assert MAX_UPLOAD_BYTES >= 10 * 1024 * 1024


def test_double_extension_detection():
    content = b"echo 'malicious payload'"
    result = analyze_file(content, "invoice.pdf.exe")

    rules = [ind["rule"] for ind in result["indicators"]]
    assert "DOUBLE_EXTENSION" in rules
    assert result["risk_score"] >= 35


def test_extension_mismatch_detection():
    pe_header = b"MZ\x90\x00\x03\x00\x00\x00"
    result = analyze_file(pe_header, "report.pdf")

    rules = [ind["rule"] for ind in result["indicators"]]
    assert "EXT_MISMATCH" in rules
    assert result["risk_score"] >= 40


def test_pdf_embedded_script_detection():
    pdf_with_js = b"%PDF-1.4 /JavaScript (app.alert('XSS'))"
    result = analyze_file(pdf_with_js, "sample.pdf")

    rules = [ind["rule"] for ind in result["indicators"]]
    assert "EMBEDDED_JAVASCRIPT" in rules
    assert result["risk_score"] >= 30


def test_pdf_launch_action_detection():
    pdf = b"%PDF-1.4 /OpenAction << /S /Launch /F (cmd.exe) >>"
    result = analyze_file(pdf, "launch.pdf")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "PDF_LAUNCH_ACTION" in rules
    assert "SUSPICIOUS_COMMAND_STRINGS" in rules


def _flate_pdf(payload: bytes) -> bytes:
    compressed = zlib.compress(payload)
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Length "
        + str(len(compressed)).encode()
        + b" /Filter /FlateDecode >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )


def test_compressed_pdf_javascript_is_detected():
    pdf = _flate_pdf(b"<< /JavaScript (app.alert(1)) >>")
    assert b"/JavaScript" not in pdf
    result = analyze_file(pdf, "compressed_script.pdf")
    match = next(ind for ind in result["indicators"] if ind["rule"] == "EMBEDDED_JAVASCRIPT")
    assert "compressed" in match["evidence"].lower()
    assert result["stats"]["pdf_streams_decoded"] >= 1


def test_compressed_pdf_launch_action_is_detected():
    pdf = _flate_pdf(b"<< /OpenAction << /S /Launch /F (cmd.exe) >> >>")
    assert b"/OpenAction" not in pdf
    assert b"/Launch" not in pdf
    result = analyze_file(pdf, "compressed_launch.pdf")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "PDF_LAUNCH_ACTION" in rules
    match = next(ind for ind in result["indicators"] if ind["rule"] == "PDF_LAUNCH_ACTION")
    assert "compressed" in match["evidence"].lower()


def test_compressed_pdf_without_direct_length():
    compressed = zlib.compress(b"<< /JavaScript (app.alert(1)) >>")
    pdf = b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj\n%%EOF\n"
    assert b"/JavaScript" not in pdf
    result = analyze_file(pdf, "stream_without_length.pdf")
    assert "EMBEDDED_JAVASCRIPT" in [ind["rule"] for ind in result["indicators"]]


def test_benign_pdfs_stay_low():
    samples = {
        "invoice.pdf": _flate_pdf(b"Invoice 1001. Total due 42.00. Thank you for your business."),
        "quarterly_report.pdf": _flate_pdf(b"Quarterly operations report for the finance team. Page 1 of 2."),
        "blank_catalog.pdf": (
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\n"
            b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
        ),
    }
    for name, pdf in samples.items():
        result = analyze_file(pdf, name)
        rules = [ind["rule"] for ind in result["indicators"]]
        assert "EMBEDDED_JAVASCRIPT" not in rules, name
        assert "PDF_LAUNCH_ACTION" not in rules, name
        assert result["risk_score"] < 25, (name, result["risk_score"], rules)


def test_pdf_flate_expansion_is_capped():
    pdf = _flate_pdf(b"\x00" * (2 * 1024 * 1024))
    result = analyze_file(pdf, "wide_stream.pdf")
    assert result["stats"]["elapsed_ms"] < 2500
    assert result["stats"]["pdf_streams_decoded"] == 1
    assert result["risk_score"] < 25
    assert "EMBEDDED_JAVASCRIPT" not in [ind["rule"] for ind in result["indicators"]]
    assert "PDF_LAUNCH_ACTION" not in [ind["rule"] for ind in result["indicators"]]


def test_rtlo_filename_detection():
    result = analyze_file(b"not malware", "invoice.pdf\u202eexe.txt")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "RTLO_FILENAME" in rules


def test_ole_compound_document_detection():
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"Root Entry VBA Macros"
    result = analyze_file(ole, "invoice.doc")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "OLE_COMPOUND_DOCUMENT" in rules
    assert "MACRO_ENABLED_DOCUMENT" in rules


def test_macro_enabled_office_zip():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/vbaProject.bin", b"VBA project stub")
        archive.writestr("word/document.xml", b"<w:document />")
    result = analyze_file(buffer.getvalue(), "invoice.docm")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "MACRO_ENABLED_DOCUMENT" in rules


def test_archive_path_traversal_and_hidden_member():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../escape.txt", b"zip slip")
        archive.writestr(".hidden.bat", b"echo stealth")
    result = analyze_file(buffer.getvalue(), "slip.zip")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "PATH_TRAVERSAL" in rules
    assert "HIDDEN_ARCHIVE_MEMBER" in rules
    assert "ARCHIVE_CONTAINS_EXECUTABLE" in rules


def test_nested_archive_recursion():
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("payload.ps1", b"powershell -enc AQID")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("inner.zip", inner.getvalue())
    result = analyze_file(outer.getvalue(), "bundle.zip")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "NESTED_ARCHIVE" in rules
    assert "ARCHIVE_CONTAINS_EXECUTABLE" in rules
    assert result["stats"]["max_archive_depth"] >= 2
    assert result["stats"]["files_inspected"] >= 3


def test_recursive_archive_inspects_100_plus_members():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for index in range(110):
            archive.writestr(f"docs/file_{index:03d}.txt", b"ok")
        archive.writestr("docs/run.cmd", b"calc.exe")
    result = analyze_file(buffer.getvalue(), "bulk.zip")
    assert result["stats"]["archive_members_scanned"] >= 100
    assert result["stats"]["files_inspected"] >= 100
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "ARCHIVE_CONTAINS_EXECUTABLE" in rules


def test_eicar_test_file():
    result = analyze_file(EICAR_SIGNATURE, "eicar.com")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "EICAR_TEST_FILE" in rules
    assert result["risk_score"] == 0
    assert "harmless" in result["guidance"]["next_step"].lower() or "test file" in result["guidance"]["next_step"].lower()


def test_encrypted_archive_warning():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("secret.txt", b"hidden")
        archive.getinfo("secret.txt").flag_bits |= 0x1
    result = analyze_file(buffer.getvalue(), "locked.zip")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "ENCRYPTED_ARCHIVE" in rules
    assert "password" in result["guidance"]["next_step"].lower()


def test_lnk_suspicious_target():
    payload = LNK_MAGIC + b"\x00" * 20 + b"powershell.exe -nop -w hidden"
    result = analyze_file(payload, "invoice.lnk")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "LNK_SUSPICIOUS_TARGET" in rules


def test_html_smuggling_and_svg_script():
    html = b"<!DOCTYPE html><a download='x.exe' href='#'></a><script>atob('QQ=='); URL.createObjectURL(blob);</script>"
    html_result = analyze_file(html, "invoice.html")
    assert "HTML_SMUGGLING" in [ind["rule"] for ind in html_result["indicators"]]

    svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
    svg_result = analyze_file(svg, "logo.svg")
    assert "SVG_EMBEDDED_SCRIPT" in [ind["rule"] for ind in svg_result["indicators"]]


def test_iso_and_onenote_containers():
    iso = bytearray(32769 + 5)
    iso[32769:32774] = b"CD001"
    iso_result = analyze_file(bytes(iso), "setup.iso")
    assert iso_result["detected_type"] == "application/x-iso9660-image"
    assert "DISK_IMAGE_CONTAINER" in [ind["rule"] for ind in iso_result["indicators"]]

    one_result = analyze_file(ONENOTE_MAGIC + b"section", "notes.one")
    assert "ONENOTE_CONTAINER" in [ind["rule"] for ind in one_result["indicators"]]


def test_zip_bomb_ratio_detection():
    buffer = io.BytesIO()
    zeros = b"\x00" * (10 * 1024 * 1024)
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("huge.bin", zeros)
    result = analyze_file(buffer.getvalue(), "bomb.zip")
    rules = [ind["rule"] for ind in result["indicators"]]
    assert "ZIP_BOMB_RATIO" in rules


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_index_route(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"FileGuard" in response.data
    assert b"local-scan" in response.data
    assert b"Privacy" in response.data
    assert b"download-json-btn" in response.data
    assert b"Download JSON" in response.data


def test_scan_api_no_file(client):
    response = client.post("/api/scan")
    assert response.status_code == 400
    assert response.get_json()["error"] == "No file uploaded"


def test_scan_api_valid_file(client):
    data = {
        "file": (io.BytesIO(b"MZ" + os.urandom(2048)), "urgent_invoice.pdf.exe")
    }
    response = client.post("/api/scan", data=data, content_type="multipart/form-data")

    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["filename"] == "urgent_invoice.pdf.exe"
    assert json_data["severity"] in ["HIGH", "CRITICAL"]
    assert len(json_data["indicators"]) >= 2
    assert json_data["stats"]["indicators_evaluated"] == len(SECURITY_INDICATORS)
    assert json_data["guidance"]["next_step"]
    assert json_data["privacy"]["files_stored"] is False
    assert json_data["privacy"]["scan_mode"] == "server"
    assert json_data["report_version"] == REPORT_VERSION
    assert "report_version" in json_data
    assert set(json_data) == {
        "report_version",
        "generated_at",
        "filename",
        "sha256",
        "size",
        "detected_type",
        "entropy",
        "risk_score",
        "severity",
        "indicators",
        "guidance",
        "privacy",
        "stats",
    }


def test_scan_api_file_too_large(client):
    data = {"file": (io.BytesIO(b"a" * (MAX_UPLOAD_BYTES + 1)), "huge.bin")}
    response = client.post("/api/scan", data=data, content_type="multipart/form-data")
    assert response.status_code == 413


def test_hash_lookup_rejects_file_bytes(client):
    response = client.post("/api/hash-lookup", json={"sha256": "not-a-hash"})
    assert response.status_code == 400
    assert b"hash" in response.data.lower()


def test_cli_json_matches_saved_file(tmp_path, capsys):
    sample = tmp_path / "note.txt"
    sample.write_bytes(b"Hello world! This is a benign text file.")
    report_path = tmp_path / "note-report.json"

    code = scan_cli([str(sample), "--json", "-o", str(report_path)])
    captured = capsys.readouterr()

    assert code == 0
    assert "FileGuard Analysis" not in captured.out
    from_stdout = json.loads(captured.out)
    from_file = json.loads(report_path.read_text(encoding="utf-8"))
    assert from_stdout == from_file
    assert captured.out == render_report_json(from_stdout)
    assert from_file["report_version"] == REPORT_VERSION
    assert from_file["privacy"]["scan_mode"] == "cli"
    assert from_file["privacy"]["bytes_leave_device"] is False
    assert from_file["privacy"]["files_stored"] is False
    assert "size" in from_file
    assert from_file["filename"] == str(sample)

    expected = analyze_file(sample.read_bytes(), str(sample), scan_mode="cli")
    assert set(from_file) == set(expected)
    assert from_file["sha256"] == expected["sha256"]
    assert from_file["risk_score"] == expected["risk_score"]
    assert from_file["indicators"] == expected["indicators"]
    assert from_file["guidance"] == expected["guidance"]


def test_cli_summary_still_prints_and_writes_report(tmp_path, capsys):
    sample = tmp_path / "note.txt"
    sample.write_bytes(b"Hello world! This is a benign text file.")
    report_path = tmp_path / "note-report.json"

    code = scan_cli([str(sample), "-o", str(report_path)])
    captured = capsys.readouterr()

    assert code == 0
    assert "FileGuard Analysis" in captured.out
    assert f"Report:     {report_path}" in captured.out
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["severity"] == "LOW"
    assert saved["privacy"]["scan_mode"] == "cli"


def test_cli_missing_file(tmp_path, capsys):
    missing = tmp_path / "nope.bin"
    code = scan_cli([str(missing)])
    captured = capsys.readouterr()
    assert code == 1
    assert "not found" in captured.err.lower()


def test_cli_entrypoint_json(tmp_path):
    sample = tmp_path / "note.txt"
    sample.write_bytes(b"ticket me")
    completed = subprocess.run(
        [sys.executable, os.path.join(ROOT, "app.py"), "scan", str(sample), "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["privacy"]["scan_mode"] == "cli"
    assert report["size"] == len(b"ticket me")
    assert "FileGuard Analysis" not in completed.stdout
