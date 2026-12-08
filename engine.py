from __future__ import annotations

import hashlib
import io
import math
import struct
import time
import zipfile
import zlib
from collections import Counter
from datetime import datetime, timezone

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
    "ENCRYPTED_ARCHIVE",
    "LNK_SUSPICIOUS_TARGET",
    "HTML_SMUGGLING",
    "SVG_EMBEDDED_SCRIPT",
    "DISK_IMAGE_CONTAINER",
    "ONENOTE_CONTAINER",
    "PE_INVALID_HEADER",
    "EICAR_TEST_FILE",
]

REPORT_VERSION = 1

MAX_ARCHIVE_MEMBERS = 128
MAX_ARCHIVE_DEPTH = 6
MAX_MEMBER_BYTES = 2 * 1024 * 1024
MAX_UPLOAD_BYTES = 12 * 1024 * 1024
MAX_ANALYZE_SECONDS = 2.5
MAX_PDF_STREAMS = 40
MAX_PDF_STREAM_SCAN = 80
MAX_PDF_STREAM_INPUT = 512 * 1024
MAX_PDF_STREAM_OUTPUT = 256 * 1024
MAX_PDF_DECODED_TOTAL = 1024 * 1024
MAX_PDF_DICT_LOOKBACK = 2048
ZIP_BOMB_RATIO_THRESHOLD = 100
ZIP_BOMB_UNCOMPRESSED_MIN = 10 * 1024 * 1024

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
ONENOTE_MAGIC = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
ISO_MAGIC = b"CD001"
ISO_OFFSETS = (32769, 34817, 37633)

MAGIC_SIGNATURES = [
    (b"MZ", "application/x-dosexec", "PE Executable"),
    (b"\x7fELF", "application/x-executable", "ELF Executable"),
    (b"%PDF", "application/pdf", "PDF Document"),
    (b"PK\x03\x04", "application/zip", "ZIP Archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage", "OLE Compound Document"),
    (LNK_MAGIC, "application/x-ms-shortcut", "Windows Shortcut"),
    (ONENOTE_MAGIC, "application/onenote", "OneNote Section"),
    (b"\x89PNG", "image/png", "PNG Image"),
    (b"\xff\xd8\xff", "image/jpeg", "JPEG Image"),
    (b"GIF8", "image/gif", "GIF Image"),
    (b"Rar!", "application/x-rar", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7z Archive"),
]

EXECUTABLE_EXTS = {
    ".exe", ".dll", ".vbs", ".bat", ".cmd", ".ps1", ".js", ".scr", ".msi", ".com",
    ".lnk", ".hta", ".iso", ".img", ".one",
}
DOCUMENT_EXTS = {".pdf", ".docx", ".xlsx", ".docm", ".xlsm", ".txt", ".png", ".jpg", ".jpeg", ".gif"}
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

HTML_SMUGGLING_MARKERS = (
    "createobjecturl",
    "mssaveoropenblob",
    "mssaveblob",
    "application/octet-stream",
    "atob(",
    "fromcharcode",
    "download=",
)

PDF_LAUNCH_MARKERS = ("/launch", "/openaction", "/embeddedfile")
NATURALLY_COMPRESSED_MIMES = {
    "application/zip",
    "image/png",
    "image/jpeg",
    "image/gif",
    "application/x-rar",
    "application/x-7z-compressed",
    "application/x-iso9660-image",
}

INDICATOR_ADVICE = {
    "DOUBLE_EXTENSION": "Windows may hide the real extension. Treat this as a program, not a document. Do not open it.",
    "EXT_MISMATCH": "The name does not match the real file type. This is a common disguise. Do not open it.",
    "RTLO_FILENAME": "The name uses a hidden Unicode trick to look like a safe document. Do not open it.",
    "HIGH_ENTROPY": "Contents look packed or encrypted. That can be legitimate compression, or hidden malware. Be cautious.",
    "EMBEDDED_JAVASCRIPT": "This document can run script when opened. Do not open it in a normal PDF or browser session.",
    "PDF_LAUNCH_ACTION": "This PDF tries to launch another file or program. Close it and delete it if it was unexpected.",
    "SUSPICIOUS_COMMAND_STRINGS": "The file mentions command-line tools used to download or run malware. Do not open it.",
    "MACRO_ENABLED_DOCUMENT": "Macros can take over a computer. Keep macros disabled and do not enable content.",
    "OLE_COMPOUND_DOCUMENT": "Old Office containers often carry macros. Open only if you fully trust the sender.",
    "ARCHIVE_CONTAINS_EXECUTABLE": "This archive hides a program or script. Extract nothing from it.",
    "NESTED_ARCHIVE": "Nested ZIPs are used to hide payloads from scanners. Inspect only in an isolated environment.",
    "PATH_TRAVERSAL": "Member names try to write files outside the folder (zip-slip). Do not extract this archive.",
    "ZIP_BOMB_RATIO": "This archive expands far more than it should and can freeze a computer. Do not extract it.",
    "HIDDEN_ARCHIVE_MEMBER": "Hidden files inside archives are easy to miss. Do not extract until you list every member.",
    "ENCRYPTED_ARCHIVE": "A password lock stops scanners (including this one) from seeing inside. Do not type a password from an unexpected email.",
    "LNK_SUSPICIOUS_TARGET": "Windows shortcuts can silently launch programs. Do not double-click .lnk attachments.",
    "HTML_SMUGGLING": "This page can rebuild a malware file in your browser to bypass email filters. Do not open it.",
    "SVG_EMBEDDED_SCRIPT": "SVG images can contain script. Do not open this in a browser.",
    "DISK_IMAGE_CONTAINER": "ISO/IMG files are used to skip Windows' 'downloaded file' warning. Do not mount unexpected disk images.",
    "ONENOTE_CONTAINER": "OneNote files have been used to deliver malware. Do not open unexpected .one attachments.",
    "PE_INVALID_HEADER": "This looks like a Windows program with a broken or truncated header, which is unusual. Do not run it.",
    "EICAR_TEST_FILE": "This is the standard antivirus test file. It is harmless and used to confirm scanners work.",
}

SEVERITY_NEXT_STEP = {
    "CRITICAL": "Do not open this file. Delete it, or only inspect it on a disposable/offline computer. Confirm with the sender using a call or text, not by opening the attachment.",
    "HIGH": "Do not open this file until you independently trust the sender. Do not enable macros, click embedded links, or extract archives.",
    "MEDIUM": "Pause before opening. Verify the sender on another channel. If this was unexpected, delete it.",
    "LOW": "No strong static warning signs. This is not a guarantee of safety—still avoid opening unexpected attachments.",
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
    for offset in ISO_OFFSETS:
        if len(file_bytes) >= offset + 5 and file_bytes[offset:offset + 5] == ISO_MAGIC:
            return "application/x-iso9660-image"
    stripped = file_bytes.lstrip().lower()
    if stripped.startswith(b"<svg") or (stripped.startswith(b"<?xml") and b"<svg" in stripped[:512]):
        return "image/svg+xml"
    if stripped.startswith(b"<html") or stripped.startswith(b"<!doctype html"):
        return "text/html"
    return "application/octet-stream"


def parse_pe_header(file_bytes: bytes) -> dict | None:
    if len(file_bytes) < 64 or file_bytes[:2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", file_bytes, 0x3C)[0]
    except struct.error:
        return {"valid": False}
    if e_lfanew < 64 or e_lfanew + 24 > len(file_bytes):
        return {"valid": False}
    if file_bytes[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return {"valid": False}
    machine, section_count = struct.unpack_from("<HH", file_bytes, e_lfanew + 4)
    return {"valid": True, "machine": machine, "sections": section_count}


def _add_indicator(indicators: list, seen: set, rule: str, points: int, evidence: str) -> int:
    if rule in seen:
        return 0
    seen.add(rule)
    indicators.append({
        "rule": rule,
        "points": points,
        "evidence": evidence,
        "advice": INDICATOR_ADVICE.get(rule, ""),
    })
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


def _last_pdf_length(lookback: bytes) -> int | None:
    token = b"/Length"
    best = None
    start = 0
    while True:
        found = lookback.find(token, start)
        if found == -1:
            return best
        start = found + len(token)
        nxt = lookback[start:start + 1]
        if nxt.isalnum():
            continue
        index = start
        while index < len(lookback) and lookback[index] in b" \t\r\n":
            index += 1
        end = index
        while end < len(lookback) and 48 <= lookback[end] <= 57:
            end += 1
        if end > index:
            best = int(lookback[index:end])


def _inflate_capped(data: bytes, limit: int) -> bytes | None:
    if not data or limit <= 0:
        return None
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            decoder = zlib.decompressobj(wbits)
            out = decoder.decompress(data, limit)
        except zlib.error:
            continue
        if len(out) < limit:
            try:
                out += decoder.flush()
            except zlib.error:
                pass
            out = out[:limit]
        if out:
            return out
    return None


def decode_pdf_flate_streams(file_bytes: bytes, deadline: float) -> tuple[bytes, int]:
    """Inflate FlateDecode streams up to a hard output cap. Image streams are skipped."""
    pieces: list[bytes] = []
    total = 0
    attempts = 0
    decoded = 0
    seen_keywords = 0
    cursor = 0
    while (
        seen_keywords < MAX_PDF_STREAM_SCAN
        and attempts < MAX_PDF_STREAMS
        and total < MAX_PDF_DECODED_TOTAL
        and time.perf_counter() <= deadline
    ):
        found = file_bytes.find(b"stream", cursor)
        if found == -1:
            break
        cursor = found + 6
        seen_keywords += 1
        if found >= 3 and file_bytes[found - 3:found] == b"end":
            continue
        if found > 0 and file_bytes[found - 1] not in b" \t\r\n>":
            continue
        if cursor >= len(file_bytes):
            continue
        if file_bytes[cursor:cursor + 2] == b"\r\n":
            data_start = cursor + 2
        elif file_bytes[cursor] in (10, 13):
            data_start = cursor + 1
        else:
            continue

        lookback = file_bytes[max(0, found - MAX_PDF_DICT_LOOKBACK):found]
        if b"/FlateDecode" not in lookback:
            continue
        if b"/Subtype /Image" in lookback or b"/Subtype/Image" in lookback:
            continue

        length = _last_pdf_length(lookback)
        if length is None:
            end = file_bytes.find(b"endstream", data_start, data_start + MAX_PDF_STREAM_INPUT)
            if end == -1:
                chunk = file_bytes[data_start:data_start + MAX_PDF_STREAM_INPUT]
            else:
                chunk = file_bytes[data_start:end]
                if chunk.endswith(b"\r\n"):
                    chunk = chunk[:-2]
                elif chunk.endswith((b"\n", b"\r")):
                    chunk = chunk[:-1]
        else:
            chunk = file_bytes[data_start:data_start + min(max(length, 0), MAX_PDF_STREAM_INPUT)]

        attempts += 1
        room = min(MAX_PDF_STREAM_OUTPUT, MAX_PDF_DECODED_TOTAL - total)
        inflated = _inflate_capped(chunk, room)
        if not inflated:
            continue
        pieces.append(inflated)
        total += len(inflated)
        decoded += 1
    return b"\n".join(pieces), decoded


def inspect_content_heuristics(
    file_bytes: bytes,
    filename: str,
    detected_mime: str,
    entropy: float,
    indicators: list,
    seen: set,
    stats: dict | None = None,
    deadline: float | None = None,
) -> int:
    score = 0
    parts = _filename_parts(filename)
    ext = f".{parts[-1]}" if parts else ""

    if EICAR_SIGNATURE in file_bytes[:1024] or EICAR_SIGNATURE in file_bytes:
        score += _add_indicator(
            indicators,
            seen,
            "EICAR_TEST_FILE",
            0,
            "Standard EICAR antivirus test signature found. This is a harmless test file.",
        )

    executable_mimes = {"application/x-dosexec", "application/x-executable", "application/x-ms-shortcut"}
    if ext in DOCUMENT_EXTS | IMAGE_EXTS and detected_mime in executable_mimes | {"application/x-ole-storage", "application/x-iso9660-image"}:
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

    if detected_mime == "application/x-dosexec":
        pe = parse_pe_header(file_bytes)
        if pe is not None and not pe.get("valid"):
            score += _add_indicator(
                indicators,
                seen,
                "PE_INVALID_HEADER",
                15,
                "MZ DOS stub found, but the PE header is missing or invalid.",
            )

    if deadline is None:
        deadline = time.perf_counter() + MAX_ANALYZE_SECONDS

    text_sample = file_bytes[:65536].decode("latin-1", errors="ignore")
    text_lower = text_sample.lower()

    if detected_mime == "application/x-ms-shortcut" or ext == ".lnk":
        lnk_needles = ("powershell", "cmd.exe", "wscript", "http://", "https://", ".exe", ".dll", ".ps1", ".js", "\\\\")
        if any(needle in text_lower for needle in lnk_needles):
            score += _add_indicator(
                indicators,
                seen,
                "LNK_SUSPICIOUS_TARGET",
                40,
                "Windows shortcut (.lnk) references a program, script, or remote path.",
            )

    if detected_mime == "application/x-iso9660-image" or ext in {".iso", ".img"}:
        score += _add_indicator(
            indicators,
            seen,
            "DISK_IMAGE_CONTAINER",
            15,
            "ISO/IMG disk image detected. These are widely used to bypass 'downloaded file' protections.",
        )

    if detected_mime == "application/onenote" or ext == ".one":
        score += _add_indicator(
            indicators,
            seen,
            "ONENOTE_CONTAINER",
            15,
            "OneNote section container detected; unexpected .one attachments are a known malware channel.",
        )

    if detected_mime == "application/pdf" or ext == ".pdf":
        decoded, decoded_count = decode_pdf_flate_streams(file_bytes, deadline)
        if stats is not None:
            stats["pdf_streams_decoded"] = decoded_count
        pdf_text = text_sample
        pdf_lower = text_lower
        if decoded:
            pdf_text = text_sample + "\n" + decoded.decode("latin-1", errors="ignore")
            pdf_lower = pdf_text.lower()
        javascript_in_raw = "/javascript" in text_lower or "/JS" in text_sample
        launch_in_raw = any(marker in text_lower for marker in PDF_LAUNCH_MARKERS)
        if "/javascript" in pdf_lower or "/JS" in pdf_text:
            score += _add_indicator(
                indicators,
                seen,
                "EMBEDDED_JAVASCRIPT",
                30,
                "PDF structure contains embedded JavaScript tags."
                if javascript_in_raw
                else "Compressed PDF stream contains embedded JavaScript tags.",
            )
        if any(marker in pdf_lower for marker in PDF_LAUNCH_MARKERS):
            score += _add_indicator(
                indicators,
                seen,
                "PDF_LAUNCH_ACTION",
                25,
                "PDF contains Launch/OpenAction/EmbeddedFile directives that can execute or drop payloads."
                if launch_in_raw
                else "Compressed PDF stream contains Launch, OpenAction, or EmbeddedFile directives.",
            )

    if detected_mime == "image/svg+xml" or ext == ".svg":
        if "<script" in text_lower or "javascript:" in text_lower or "onload=" in text_lower:
            score += _add_indicator(
                indicators,
                seen,
                "SVG_EMBEDDED_SCRIPT",
                30,
                "SVG image contains script or event-handler attributes.",
            )

    if detected_mime == "text/html" or ext in {".html", ".htm", ".hta"}:
        smuggling_hits = sum(1 for marker in HTML_SMUGGLING_MARKERS if marker in text_lower)
        if smuggling_hits >= 2:
            score += _add_indicator(
                indicators,
                seen,
                "HTML_SMUGGLING",
                35,
                "HTML uses blob/base64/download patterns typical of HTML smuggling.",
            )
        elif "<script" in text_lower or "javascript:" in text_lower:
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


def inspect_zip_archive(file_bytes: bytes, indicators: list, seen: set, stats: dict, depth: int, deadline: float) -> int:
    score = 0
    if depth > MAX_ARCHIVE_DEPTH:
        return score
    if time.perf_counter() > deadline:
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
    encrypted_hits = []

    with archive:
        members = archive.infolist()[:MAX_ARCHIVE_MEMBERS]
        for info in members:
            if stats["files_inspected"] >= MAX_ARCHIVE_MEMBERS or time.perf_counter() > deadline:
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

            if info.flag_bits & 0x1:
                encrypted_hits.append(name)

            uncompressed = int(info.file_size or 0)
            compressed = int(info.compress_size or 0)
            if compressed > 0 and uncompressed >= ZIP_BOMB_UNCOMPRESSED_MIN:
                ratio = uncompressed / compressed
                if ratio >= ZIP_BOMB_RATIO_THRESHOLD:
                    bomb_hits.append(f"{name} ({ratio:.0f}:1)")

            if info.is_dir() or info.flag_bits & 0x1:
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
                    score += inspect_zip_archive(child_bytes, indicators, seen, stats, depth + 1, deadline)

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

    if encrypted_hits:
        score += _add_indicator(
            indicators,
            seen,
            "ENCRYPTED_ARCHIVE",
            25,
            f"Password-protected ZIP member(s) block inspection: {encrypted_hits[0]}. This is a common phishing filter bypass.",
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


def build_guidance(severity: str, indicators: list) -> dict:
    rules = [item["rule"] for item in indicators]
    if rules == ["EICAR_TEST_FILE"] or (rules and set(rules) <= {"EICAR_TEST_FILE"}):
        return {
            "summary": "Antivirus test file recognized.",
            "next_step": INDICATOR_ADVICE["EICAR_TEST_FILE"],
        }
    if "ENCRYPTED_ARCHIVE" in rules:
        extra = " Because the archive is encrypted, FileGuard could not see the inner files. Do not type a password from an unexpected email."
    else:
        extra = ""
    return {
        "summary": f"Static inspection finished with {severity} severity.",
        "next_step": SEVERITY_NEXT_STEP.get(severity, SEVERITY_NEXT_STEP["LOW"]) + extra,
    }


def analyze_file(file_bytes: bytes, filename: str, scan_mode: str = "server") -> dict:
    started = time.perf_counter()
    deadline = started + MAX_ANALYZE_SECONDS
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
        "files_stored": False,
        "timed_out": False,
    }

    pe_info = parse_pe_header(file_bytes)
    if pe_info:
        stats["pe"] = pe_info

    score = 0
    score += inspect_filename_heuristics(filename, indicators, seen)
    score += inspect_content_heuristics(
        file_bytes, filename, detected_mime, entropy, indicators, seen, stats, deadline
    )

    if detected_mime == "application/zip" or zipfile.is_zipfile(io.BytesIO(file_bytes)):
        score += inspect_zip_archive(file_bytes, indicators, seen, stats, depth=1, deadline=deadline)

    stats["timed_out"] = time.perf_counter() > deadline
    final_score = min(score, 100)
    if final_score >= 75:
        severity = "CRITICAL"
    elif final_score >= 50:
        severity = "HIGH"
    elif final_score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    if any(item["rule"] == "EICAR_TEST_FILE" for item in indicators) and final_score == 0:
        severity = "LOW"

    stats["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)

    return {
        "report_version": REPORT_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "filename": filename,
        "sha256": sha256,
        "size": len(file_bytes),
        "detected_type": detected_mime,
        "entropy": entropy,
        "risk_score": final_score,
        "severity": severity,
        "indicators": indicators,
        "guidance": build_guidance(severity, indicators),
        "privacy": {
            "files_stored": False,
            "bytes_leave_device": scan_mode == "server",
            "scan_mode": scan_mode,
        },
        "stats": stats,
    }
