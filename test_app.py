import io
import os
import zipfile
import pytest
from app import app
from engine import (
    MAX_ARCHIVE_MEMBERS,
    SECURITY_INDICATORS,
    analyze_file,
    calculate_entropy,
)


def test_calculate_entropy_zero_and_uniform():
    assert calculate_entropy(b"") == 0.0
    assert calculate_entropy(b"AAAAAAA") == 0.0


def test_analyze_clean_file():
    content = b"Hello world! This is a benign text file."
    result = analyze_file(content, "document.txt")

    assert result["filename"] == "document.txt"
    assert result["risk_score"] == 0
    assert result["severity"] == "LOW"
    assert len(result["indicators"]) == 0
    assert result["stats"]["indicators_evaluated"] == 14
    assert result["stats"]["files_inspected"] == 1
    assert result["stats"]["elapsed_ms"] >= 0


def test_security_indicator_catalog_covers_resume_scope():
    assert len(SECURITY_INDICATORS) >= 14
    assert MAX_ARCHIVE_MEMBERS >= 100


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
    assert json_data["stats"]["indicators_evaluated"] == 14
