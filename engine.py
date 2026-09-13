from __future__ import annotations

import hashlib
import io
import math
import time
import zipfile
from collections import Counter

# Public catalog — every uploaded file is evaluated against these rules.
SECURITY_INDICATORS = [
    "DOUBLE_EXTENSION",
    "EXT_MISMATCH",
    "RTLO_FILENAME",
    "HIGH_ENTROPY",
    "EMBEDDED_JAVASCRIPT",
    "PDF_LAUNCH_ACTION",
    "SUSPICIOUS_COMMAND_STRINGS",
    "MACRO_ENABLED_DOCUMENT",
    "OLE_COMPOUND_DOCUMENT",
    "ARCHIVE_CONTAINS_EXECUTABLE",
    "NESTED_ARCHIVE",
    "PATH_TRAVERSAL",
    "ZIP_BOMB_RATIO",
    "HIDDEN_ARCHIVE_MEMBER",
]

MAX_ARCHIVE_MEMBERS = 128
MAX_ARCHIVE_DEPTH = 6
MAX_MEMBER_BYTES = 2 * 1024 * 1024
ZIP_BOMB_RATIO_THRESHOLD = 100
ZIP_BOMB_UNCOMPRESSED_MIN = 10 * 1024 * 1024

MAGIC_SIGNATURES = [
    (b"MZ", "application/x-dosexec", "PE Executable"),
    (b"\x7fELF", "application/x-executable", "ELF Executable"),
    (b"%PDF", "application/pdf", "PDF Document"),
    (b"PK\x03\x04", "application/zip", "ZIP Archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage", "OLE Compound Document"),
    (b"\x89PNG", "image/png", "PNG Image"),
    (b"\xff\xd8\xff", "image/jpeg", "JPEG Image"),
    (b"GIF8", "image/gif", "GIF Image"),
    (b"Rar!", "application/x-rar", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7z Archive"),
]

EXECUTABLE_EXTS = {".exe", ".dll", ".vbs", ".bat", ".cmd", ".ps1", ".js", ".scr", ".msi", ".com"}
DOCUMENT_EXTS = {".pdf", ".docx", ".xlsx", ".docm", ".xlsm", ".txt", ".png", ".jpg", ".jpeg", ".gif"}
ARCHIVE_EXTS = {".zip", ".jar", ".docx", ".xlsx", ".docm", ".xlsm", ".pptx"}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}

MACRO_MEMBER_MARKERS = (
    "vbaproject.bin",
    "vba/vba",
    "word/vba",
    "xl/vba",
)

SUSPICIOUS_COMMAND_MARKERS = (
    "powershell",
    "frombase64string",
    "cmd.exe",
    "wscript.shell",
    "activexobject",
    "invoke-expression",
    "iex(",
    "/javascript",
    "eval(",
    "document.write",
)

PDF_LAUNCH_MARKERS = ("/launch", "/openaction", "/embeddedfile")
NATURALLY_COMPRESSED_MIMES = {
    "application/zip",
    "image/png",
    "image/jpeg",
    "image/gif",
    "application/x-rar",
    "application/x-7z-compressed",
}


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 2)


def detect_mime(file_bytes: bytes) -> str:
    for magic, mime, _ in MAGIC_SIGNATURES:
        if file_bytes.startswith(magic):
            return mime
    stripped = file_bytes.lstrip().lower()
    if stripped.startswith(b"<html") or stripped.startswith(b"<!doctype html"):
        return "text/html"
    return "application/octet-stream"


def _add_indicator(indicators: list, seen: set, rule: str, points: int, evidence: str) -> int:
    if rule in seen:
        return 0
    seen.add(rule)
    indicators.append({"rule": rule, "points": points, "evidence": evidence})
    return points


def _filename_parts(filename: str) -> list[str]:
    base = filename.replace("\\", "/").split("/")[-1]
    return [p.lower() for p in base.split(".") if p]


def inspect_filename_heuristics(filename: str, indicators: list, seen: set) -> int:
    score = 0
    if "\u202e" in filename:
        score += _add_indicator(
            indicators,
            seen,
            "RTLO_FILENAME",
            40,
            "Filename contains a right-to-left override character used to spoof extensions.",
        )

    parts = _filename_parts(filename)
    if len(parts) >= 3 and f".{parts[-2]}" in DOCUMENT_EXTS | IMAGE_EXTS and f".{parts[-1]}" in EXECUTABLE_EXTS:
        score += _add_indicator(
            indicators,
            seen,
            "DOUBLE_EXTENSION",
            35,
            f"Double extension pattern detected: '.{parts[-2]}.{parts[-1]}'",
        )
    return score


def inspect_content_heuristics(file_bytes: bytes, filename: str, detected_mime: str, entropy: float, indicators: list, seen: set) -> int:
    score = 0
    parts = _filename_parts(filename)
    ext = f".{parts[-1]}" if parts else ""

    executable_mimes = {"application/x-dosexec", "application/x-executable"}
    if ext in DOCUMENT_EXTS | IMAGE_EXTS and detected_mime in executable_mimes | {"application/x-ole-storage"}:
        score += _add_indicator(
            indicators,
            seen,
            "EXT_MISMATCH",
            40,
            f"File claims extension '{ext}' but signature indicates {detected_mime}.",
        )

    if entropy > 7.2 and detected_mime not in NATURALLY_COMPRESSED_MIMES:
        score += _add_indicator(
            indicators,
            seen,
            "HIGH_ENTROPY",
            20,
            f"High Shannon entropy ({entropy}/8.0) suggests compressed, packed, or encrypted payload.",
        )

    text_sample = file_bytes[:65536].decode("latin-1", errors="ignore")
    text_lower = text_sample.lower()

    if detected_mime == "application/pdf" or ext == ".pdf":
        if "/javascript" in text_lower or "/js" in text_sample:
            score += _add_indicator(
                indicators,
                seen,
                "EMBEDDED_JAVASCRIPT",
                30,
                "PDF structure contains embedded JavaScript tags.",
            )
        if any(marker in text_lower for marker in PDF_LAUNCH_MARKERS):
            score += _add_indicator(
                indicators,
                seen,
                "PDF_LAUNCH_ACTION",
                25,
                "PDF contains Launch/OpenAction/EmbeddedFile directives that can execute or drop payloads.",
            )

    if detected_mime == "text/html" or ext in {".html", ".htm"}:
        if "<script" in text_lower or "javascript:" in text_lower:
            score += _add_indicator(
                indicators,
                seen,
                "EMBEDDED_JAVASCRIPT",
                25,
                "HTML document contains embedded or inline JavaScript.",
            )

    if any(marker in text_lower for marker in SUSPICIOUS_COMMAND_MARKERS):
        score += _add_indicator(
            indicators,
            seen,
            "SUSPICIOUS_COMMAND_STRINGS",
            20,
            "File contents include command-execution or obfuscation strings (PowerShell, WScript, eval, etc.).",
        )

    if detected_mime == "application/x-ole-storage":
        score += _add_indicator(
            indicators,
            seen,
            "OLE_COMPOUND_DOCUMENT",
            15,
            "OLE compound document container detected; common carrier for legacy Office macros.",
        )
        if "vba" in text_lower or "macros" in text_lower:
            score += _add_indicator(
                indicators,
                seen,
                "MACRO_ENABLED_DOCUMENT",
                30,
                "OLE storage contains VBA/macro-related streams.",
            )

    return score


def inspect_zip_archive(file_bytes: bytes, indicators: list, seen: set, stats: dict, depth: int) -> int:
    score = 0
    if depth > MAX_ARCHIVE_DEPTH:
        return score
    if not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        return score

    try:
        archive = zipfile.ZipFile(io.BytesIO(file_bytes))
    except Exception:
        return score

    stats["max_archive_depth"] = max(stats["max_archive_depth"], depth)
    executable_hits = []
    nested_hits = []
    hidden_hits = []
    traversal_hits = []
    bomb_hits = []
    macro_hits = []

    with archive:
        members = archive.infolist()[:MAX_ARCHIVE_MEMBERS]
        for info in members:
            if stats["files_inspected"] >= MAX_ARCHIVE_MEMBERS:
                break

            name = info.filename or ""
            stats["files_inspected"] += 1
            stats["archive_members_scanned"] += 1

            normalized = name.replace("\\", "/")
            lower_name = normalized.lower()
            leaf = normalized.split("/")[-1]

            if ".." in normalized.split("/") or normalized.startswith("/") or (len(name) >= 2 and name[1] == ":"):
                traversal_hits.append(name)

            if leaf.startswith(".") and leaf not in {".", ".."}:
                hidden_hits.append(name)

            if any(lower_name.endswith(ext) for ext in EXECUTABLE_EXTS):
                executable_hits.append(name)

            if any(marker in lower_name for marker in MACRO_MEMBER_MARKERS):
                macro_hits.append(name)

            uncompressed = int(info.file_size or 0)
            compressed = int(info.compress_size or 0)
            if compressed > 0 and uncompressed >= ZIP_BOMB_UNCOMPRESSED_MIN:
                ratio = uncompressed / compressed
                if ratio >= ZIP_BOMB_RATIO_THRESHOLD:
                    bomb_hits.append(f"{name} ({ratio:.0f}:1)")

            if info.is_dir():
                continue

            child_bytes = b""
            try:
                if uncompressed <= MAX_MEMBER_BYTES:
                    child_bytes = archive.read(info)
            except Exception:
                child_bytes = b""

            child_mime = detect_mime(child_bytes) if child_bytes else "application/octet-stream"
            is_nested_zip = child_mime == "application/zip" or any(lower_name.endswith(ext) for ext in {".zip", ".jar"})
            if is_nested_zip:
                nested_hits.append(name)
                if child_bytes and depth < MAX_ARCHIVE_DEPTH:
                    score += inspect_zip_archive(child_bytes, indicators, seen, stats, depth + 1)

            if child_bytes:
                child_entropy = calculate_entropy(child_bytes[:65536] if len(child_bytes) > 65536 else child_bytes)
                score += inspect_content_heuristics(child_bytes, leaf, child_mime, child_entropy, indicators, seen)

    if executable_hits:
        preview = ", ".join(executable_hits[:3])
        extra = f" (+{len(executable_hits) - 3} more)" if len(executable_hits) > 3 else ""
        score += _add_indicator(
            indicators,
            seen,
            "ARCHIVE_CONTAINS_EXECUTABLE",
            30,
            f"Archive contains {len(executable_hits)} script/executable payload(s): {preview}{extra}",
        )

    if nested_hits:
        score += _add_indicator(
            indicators,
            seen,
            "NESTED_ARCHIVE",
            15,
            f"Nested archive(s) detected ({len(nested_hits)}); recursive inspection depth {stats['max_archive_depth']}.",
        )

    if traversal_hits:
        score += _add_indicator(
            indicators,
            seen,
            "PATH_TRAVERSAL",
            35,
            f"Zip-slip / path-traversal member names detected: {traversal_hits[0]}",
        )

    if bomb_hits:
        score += _add_indicator(
            indicators,
            seen,
            "ZIP_BOMB_RATIO",
            25,
            f"Extreme compression ratio on oversized member(s): {bomb_hits[0]}",
        )

    if hidden_hits:
        score += _add_indicator(
            indicators,
            seen,
            "HIDDEN_ARCHIVE_MEMBER",
            10,
            f"Hidden archive member(s) found: {hidden_hits[0]}",
        )

    if macro_hits:
        score += _add_indicator(
            indicators,
            seen,
            "MACRO_ENABLED_DOCUMENT",
            30,
            f"Office-style macro project detected: {macro_hits[0]}",
        )

    return score


def analyze_file(file_bytes: bytes, filename: str) -> dict:
    started = time.perf_counter()
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    entropy = calculate_entropy(file_bytes)
    detected_mime = detect_mime(file_bytes)

    indicators = []
    seen = set()
    stats = {
        "indicators_evaluated": len(SECURITY_INDICATORS),
        "files_inspected": 1,
        "archive_members_scanned": 0,
        "max_archive_depth": 0,
    }

    score = 0
    score += inspect_filename_heuristics(filename, indicators, seen)
    score += inspect_content_heuristics(file_bytes, filename, detected_mime, entropy, indicators, seen)

    if detected_mime == "application/zip" or zipfile.is_zipfile(io.BytesIO(file_bytes)):
        score += inspect_zip_archive(file_bytes, indicators, seen, stats, depth=1)

    final_score = min(score, 100)
    if final_score >= 75:
        severity = "CRITICAL"
    elif final_score >= 50:
        severity = "HIGH"
    elif final_score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    stats["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)

    return {
        "filename": filename,
        "sha256": sha256,
        "size": len(file_bytes),
        "detected_type": detected_mime,
        "entropy": entropy,
        "risk_score": final_score,
        "severity": severity,
        "indicators": indicators,
        "stats": stats,
    }
