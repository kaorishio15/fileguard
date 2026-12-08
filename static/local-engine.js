(function (root) {
    const SECURITY_INDICATORS = [
        "DOUBLE_EXTENSION", "EXT_MISMATCH", "RTLO_FILENAME", "HIGH_ENTROPY",
        "EMBEDDED_JAVASCRIPT", "PDF_LAUNCH_ACTION", "SUSPICIOUS_COMMAND_STRINGS",
        "MACRO_ENABLED_DOCUMENT", "OLE_COMPOUND_DOCUMENT", "ARCHIVE_CONTAINS_EXECUTABLE",
        "NESTED_ARCHIVE", "PATH_TRAVERSAL", "ZIP_BOMB_RATIO", "HIDDEN_ARCHIVE_MEMBER",
        "ENCRYPTED_ARCHIVE", "LNK_SUSPICIOUS_TARGET", "HTML_SMUGGLING", "SVG_EMBEDDED_SCRIPT",
        "DISK_IMAGE_CONTAINER", "ONENOTE_CONTAINER", "PE_INVALID_HEADER", "EICAR_TEST_FILE",
    ];

    const MAX_ARCHIVE_MEMBERS = 128;
    const MAX_ARCHIVE_DEPTH = 6;
    const MAX_MEMBER_BYTES = 2 * 1024 * 1024;
    const MAX_UPLOAD_BYTES = 12 * 1024 * 1024;
    const MAX_PDF_STREAMS = 40;
    const MAX_PDF_STREAM_SCAN = 80;
    const MAX_PDF_STREAM_INPUT = 512 * 1024;
    const MAX_PDF_STREAM_OUTPUT = 256 * 1024;
    const MAX_PDF_DECODED_TOTAL = 1024 * 1024;
    const MAX_PDF_DICT_LOOKBACK = 2048;
    const ZIP_BOMB_RATIO_THRESHOLD = 100;
    const ZIP_BOMB_UNCOMPRESSED_MIN = 10 * 1024 * 1024;

    const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    const LNK = [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];
    const ONENOTE = [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3];

    const EXECUTABLE_EXTS = [".exe", ".dll", ".vbs", ".bat", ".cmd", ".ps1", ".js", ".scr", ".msi", ".com", ".lnk", ".hta", ".iso", ".img", ".one"];
    const DOCUMENT_EXTS = [".pdf", ".docx", ".xlsx", ".docm", ".xlsm", ".txt", ".png", ".jpg", ".jpeg", ".gif"];
    const IMAGE_EXTS = [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"];
    const MACRO_MARKERS = ["vbaproject.bin", "vba/vba", "word/vba", "xl/vba"];
    const COMMAND_MARKERS = ["powershell", "frombase64string", "cmd.exe", "wscript.shell", "activexobject", "invoke-expression", "iex(", "/javascript", "eval(", "document.write"];
    const SMUGGLING = ["createobjecturl", "mssaveoropenblob", "mssaveblob", "application/octet-stream", "atob(", "fromcharcode", "download="];
    const COMPRESSED = {
        "application/zip": true, "image/png": true, "image/jpeg": true, "image/gif": true,
        "application/x-rar": true, "application/x-7z-compressed": true, "application/x-iso9660-image": true,
    };

    const ADVICE = {
        DOUBLE_EXTENSION: "Windows may hide the real extension. Treat this as a program, not a document. Do not open it.",
        EXT_MISMATCH: "The name does not match the real file type. This is a common disguise. Do not open it.",
        RTLO_FILENAME: "The name uses a hidden Unicode trick to look like a safe document. Do not open it.",
        HIGH_ENTROPY: "Contents look packed or encrypted. That can be legitimate compression, or hidden malware. Be cautious.",
        EMBEDDED_JAVASCRIPT: "This document can run script when opened. Do not open it in a normal PDF or browser session.",
        PDF_LAUNCH_ACTION: "This PDF tries to launch another file or program. Close it and delete it if it was unexpected.",
        SUSPICIOUS_COMMAND_STRINGS: "The file mentions command-line tools used to download or run malware. Do not open it.",
        MACRO_ENABLED_DOCUMENT: "Macros can take over a computer. Keep macros disabled and do not enable content.",
        OLE_COMPOUND_DOCUMENT: "Old Office containers often carry macros. Open only if you fully trust the sender.",
        ARCHIVE_CONTAINS_EXECUTABLE: "This archive hides a program or script. Extract nothing from it.",
        NESTED_ARCHIVE: "Nested ZIPs are used to hide payloads from scanners. Inspect only in an isolated environment.",
        PATH_TRAVERSAL: "Member names try to write files outside the folder (zip-slip). Do not extract this archive.",
        ZIP_BOMB_RATIO: "This archive expands far more than it should and can freeze a computer. Do not extract it.",
        HIDDEN_ARCHIVE_MEMBER: "Hidden files inside archives are easy to miss. Do not extract until you list every member.",
        ENCRYPTED_ARCHIVE: "A password lock stops scanners (including this one) from seeing inside. Do not type a password from an unexpected email.",
        LNK_SUSPICIOUS_TARGET: "Windows shortcuts can silently launch programs. Do not double-click .lnk attachments.",
        HTML_SMUGGLING: "This page can rebuild a malware file in your browser to bypass email filters. Do not open it.",
        SVG_EMBEDDED_SCRIPT: "SVG images can contain script. Do not open this in a browser.",
        DISK_IMAGE_CONTAINER: "ISO/IMG files are used to skip Windows' downloaded-file warning. Do not mount unexpected disk images.",
        ONENOTE_CONTAINER: "OneNote files have been used to deliver malware. Do not open unexpected .one attachments.",
        PE_INVALID_HEADER: "This looks like a Windows program with a broken header. Do not run it.",
        EICAR_TEST_FILE: "This is the standard antivirus test file. It is harmless and used to confirm scanners work.",
    };

    const NEXT = {
        CRITICAL: "Do not open this file. Delete it, or only inspect it on a disposable/offline computer. Confirm with the sender using a call or text, not by opening the attachment.",
        HIGH: "Do not open this file until you independently trust the sender. Do not enable macros, click embedded links, or extract archives.",
        MEDIUM: "Pause before opening. Verify the sender on another channel. If this was unexpected, delete it.",
        LOW: "No strong static warning signs. This is not a guarantee of safety—still avoid opening unexpected attachments.",
    };

    function startsWith(u8, bytes) {
        if (u8.length < bytes.length) return false;
        for (let i = 0; i < bytes.length; i += 1) {
            if (u8[i] !== bytes[i]) return false;
        }
        return true;
    }

    function latin1(u8, max) {
        const slice = u8.subarray(0, Math.min(u8.length, max || 65536));
        let out = "";
        for (let i = 0; i < slice.length; i += 1) out += String.fromCharCode(slice[i]);
        return out;
    }

    function containsBytes(u8, text) {
        return latin1(u8, u8.length).indexOf(text) !== -1;
    }

    function filenameParts(filename) {
        const base = String(filename || "").replace(/\\/g, "/").split("/").pop() || "";
        return base.split(".").filter(Boolean).map((part) => part.toLowerCase());
    }

    function calculateEntropy(u8) {
        if (!u8.length) return 0;
        const counts = new Array(256).fill(0);
        for (let i = 0; i < u8.length; i += 1) counts[u8[i]] += 1;
        let entropy = 0;
        for (let i = 0; i < 256; i += 1) {
            if (!counts[i]) continue;
            const p = counts[i] / u8.length;
            entropy -= p * Math.log2(p);
        }
        return Math.round(entropy * 100) / 100;
    }

    function detectMime(u8) {
        if (startsWith(u8, [0x4d, 0x5a])) return "application/x-dosexec";
        if (startsWith(u8, [0x7f, 0x45, 0x4c, 0x46])) return "application/x-executable";
        if (startsWith(u8, [0x25, 0x50, 0x44, 0x46])) return "application/pdf";
        if (startsWith(u8, [0x50, 0x4b, 0x03, 0x04])) return "application/zip";
        if (startsWith(u8, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return "application/x-ole-storage";
        if (startsWith(u8, LNK)) return "application/x-ms-shortcut";
        if (startsWith(u8, ONENOTE)) return "application/onenote";
        if (startsWith(u8, [0x89, 0x50, 0x4e, 0x47])) return "image/png";
        if (startsWith(u8, [0xff, 0xd8, 0xff])) return "image/jpeg";
        if (startsWith(u8, [0x47, 0x49, 0x46, 0x38])) return "image/gif";
        if (startsWith(u8, [0x52, 0x61, 0x72, 0x21])) return "application/x-rar";
        if (startsWith(u8, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return "application/x-7z-compressed";
        for (const offset of [32769, 34817, 37633]) {
            if (u8.length >= offset + 5 && latin1(u8.subarray(offset, offset + 5), 5) === "CD001") {
                return "application/x-iso9660-image";
            }
        }
        const head = latin1(u8, 512).replace(/^\s+/, "").toLowerCase();
        if (head.startsWith("<svg") || (head.startsWith("<?xml") && head.indexOf("<svg") !== -1)) return "image/svg+xml";
        if (head.startsWith("<html") || head.startsWith("<!doctype html")) return "text/html";
        return "application/octet-stream";
    }

    function parsePe(u8) {
        if (u8.length < 64 || u8[0] !== 0x4d || u8[1] !== 0x5a) return null;
        const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        const eLfanew = view.getUint32(0x3c, true);
        if (eLfanew < 64 || eLfanew + 24 > u8.length) return { valid: false };
        if (latin1(u8.subarray(eLfanew, eLfanew + 4), 4) !== "PE\u0000\u0000") return { valid: false };
        return { valid: true, machine: view.getUint16(eLfanew + 4, true), sections: view.getUint16(eLfanew + 6, true) };
    }

    function addIndicator(indicators, seen, rule, points, evidence) {
        if (seen[rule]) return 0;
        seen[rule] = true;
        indicators.push({ rule, points, evidence, advice: ADVICE[rule] || "" });
        return points;
    }

    function inspectFilename(filename, indicators, seen) {
        let score = 0;
        if (filename.indexOf("\u202e") !== -1) {
            score += addIndicator(indicators, seen, "RTLO_FILENAME", 40, "Filename contains a right-to-left override character used to spoof extensions.");
        }
        const parts = filenameParts(filename);
        if (parts.length >= 3) {
            const mid = "." + parts[parts.length - 2];
            const last = "." + parts[parts.length - 1];
            if ((DOCUMENT_EXTS.indexOf(mid) !== -1 || IMAGE_EXTS.indexOf(mid) !== -1) && EXECUTABLE_EXTS.indexOf(last) !== -1) {
                score += addIndicator(indicators, seen, "DOUBLE_EXTENSION", 35, "Double extension pattern detected: '" + mid + last + "'");
            }
        }
        return score;
    }

    function indexOfBytes(u8, pattern, from) {
        const start = from || 0;
        for (let i = start; i <= u8.length - pattern.length; i += 1) {
            let matched = true;
            for (let j = 0; j < pattern.length; j += 1) {
                if (u8[i + j] !== pattern[j]) {
                    matched = false;
                    break;
                }
            }
            if (matched) return i;
        }
        return -1;
    }

    function bytesToLatin1(u8) {
        let out = "";
        const step = 8192;
        for (let i = 0; i < u8.length; i += step) {
            out += String.fromCharCode.apply(null, u8.subarray(i, Math.min(u8.length, i + step)));
        }
        return out;
    }

    function lastPdfLength(lookback) {
        const token = "/Length";
        let best = null;
        let start = 0;
        while (start < lookback.length) {
            const found = lookback.indexOf(token, start);
            if (found === -1) return best;
            start = found + token.length;
            const nxt = lookback.charAt(start);
            if (nxt && /[A-Za-z0-9]/.test(nxt)) continue;
            let index = start;
            while (index < lookback.length && " \t\r\n".indexOf(lookback.charAt(index)) !== -1) index += 1;
            let end = index;
            while (end < lookback.length && lookback.charCodeAt(end) >= 48 && lookback.charCodeAt(end) <= 57) end += 1;
            if (end > index) best = parseInt(lookback.slice(index, end), 10);
        }
        return best;
    }

    async function inflateCapped(bytes, limit) {
        if (typeof DecompressionStream === "undefined" || !bytes.length || limit <= 0) return null;
        const formats = ["deflate", "deflate-raw"];
        for (let format = 0; format < formats.length; format += 1) {
            let reader = null;
            try {
                const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(formats[format]));
                reader = stream.getReader();
                const parts = [];
                let total = 0;
                while (total < limit) {
                    const step = await reader.read();
                    if (step.done) break;
                    const value = step.value;
                    const room = limit - total;
                    if (value.length > room) {
                        parts.push(value.subarray(0, room));
                        total += room;
                        break;
                    }
                    parts.push(value);
                    total += value.length;
                }
                try { await reader.cancel(); } catch (err) { /* stream already closed */ }
                if (!total) continue;
                const out = new Uint8Array(total);
                let offset = 0;
                parts.forEach((part) => {
                    out.set(part, offset);
                    offset += part.length;
                });
                return out;
            } catch (err) {
                if (reader) {
                    try { await reader.cancel(); } catch (ignore) { /* stream already closed */ }
                }
            }
        }
        return null;
    }

    async function decodePdfFlate(u8) {
        const streamToken = [0x73, 0x74, 0x72, 0x65, 0x61, 0x6d];
        const pieces = [];
        let total = 0;
        let attempts = 0;
        let decoded = 0;
        let seenKeywords = 0;
        let cursor = 0;
        while (seenKeywords < MAX_PDF_STREAM_SCAN && attempts < MAX_PDF_STREAMS && total < MAX_PDF_DECODED_TOTAL) {
            const found = indexOfBytes(u8, streamToken, cursor);
            if (found < 0) break;
            cursor = found + streamToken.length;
            seenKeywords += 1;
            if (found >= 3 && u8[found - 3] === 0x65 && u8[found - 2] === 0x6e && u8[found - 1] === 0x64) continue;
            if (found > 0 && " \t\r\n>".indexOf(String.fromCharCode(u8[found - 1])) === -1) continue;
            if (cursor >= u8.length) continue;
            let dataStart = cursor;
            if (u8[cursor] === 13 && u8[cursor + 1] === 10) dataStart = cursor + 2;
            else if (u8[cursor] === 10 || u8[cursor] === 13) dataStart = cursor + 1;
            else continue;

            const lookback = bytesToLatin1(u8.subarray(Math.max(0, found - MAX_PDF_DICT_LOOKBACK), found));
            if (lookback.indexOf("/FlateDecode") === -1) continue;
            if (lookback.indexOf("/Subtype /Image") !== -1 || lookback.indexOf("/Subtype/Image") !== -1) continue;

            const length = lastPdfLength(lookback);
            let chunk;
            if (length === null) {
                const end = indexOfBytes(u8, [0x65, 0x6e, 0x64, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d], dataStart);
                const endAt = end === -1 || end > dataStart + MAX_PDF_STREAM_INPUT ? dataStart + MAX_PDF_STREAM_INPUT : end;
                let sliceEnd = Math.min(endAt, u8.length);
                chunk = u8.subarray(dataStart, sliceEnd);
                if (end !== -1 && end <= dataStart + MAX_PDF_STREAM_INPUT) {
                    if (chunk.length >= 2 && chunk[chunk.length - 2] === 13 && chunk[chunk.length - 1] === 10) chunk = chunk.subarray(0, chunk.length - 2);
                    else if (chunk.length && (chunk[chunk.length - 1] === 10 || chunk[chunk.length - 1] === 13)) chunk = chunk.subarray(0, chunk.length - 1);
                }
            } else {
                const take = Math.min(Math.max(length, 0), MAX_PDF_STREAM_INPUT);
                chunk = u8.subarray(dataStart, Math.min(u8.length, dataStart + take));
            }

            attempts += 1;
            const room = Math.min(MAX_PDF_STREAM_OUTPUT, MAX_PDF_DECODED_TOTAL - total);
            const inflated = await inflateCapped(chunk, room);
            if (!inflated) continue;
            pieces.push(bytesToLatin1(inflated));
            total += inflated.length;
            decoded += 1;
        }
        return { text: pieces.join("\n"), count: decoded };
    }

    function inspectContent(u8, filename, mime, entropy, indicators, seen, pdfDecodedText) {
        let score = 0;
        const parts = filenameParts(filename);
        const ext = parts.length ? "." + parts[parts.length - 1] : "";
        const text = latin1(u8, 65536);
        const lower = text.toLowerCase();

        if (containsBytes(u8, EICAR)) {
            score += addIndicator(indicators, seen, "EICAR_TEST_FILE", 0, "Standard EICAR antivirus test signature found. This is a harmless test file.");
        }

        const mismatchMimes = {
            "application/x-dosexec": true,
            "application/x-executable": true,
            "application/x-ms-shortcut": true,
            "application/x-ole-storage": true,
            "application/x-iso9660-image": true,
        };
        if ((DOCUMENT_EXTS.indexOf(ext) !== -1 || IMAGE_EXTS.indexOf(ext) !== -1) && mismatchMimes[mime]) {
            score += addIndicator(indicators, seen, "EXT_MISMATCH", 40, "File claims extension '" + ext + "' but signature indicates " + mime + ".");
        }

        if (entropy > 7.2 && !COMPRESSED[mime]) {
            score += addIndicator(indicators, seen, "HIGH_ENTROPY", 20, "High Shannon entropy (" + entropy + "/8.0) suggests compressed, packed, or encrypted payload.");
        }

        if (mime === "application/x-dosexec") {
            const pe = parsePe(u8);
            if (pe && !pe.valid) {
                score += addIndicator(indicators, seen, "PE_INVALID_HEADER", 15, "MZ DOS stub found, but the PE header is missing or invalid.");
            }
        }

        if (mime === "application/x-ms-shortcut" || ext === ".lnk") {
            const needles = ["powershell", "cmd.exe", "wscript", "http://", "https://", ".exe", ".dll", ".ps1", ".js", "\\\\"];
            if (needles.some((n) => lower.indexOf(n) !== -1)) {
                score += addIndicator(indicators, seen, "LNK_SUSPICIOUS_TARGET", 40, "Windows shortcut (.lnk) references a program, script, or remote path.");
            }
        }

        if (mime === "application/x-iso9660-image" || ext === ".iso" || ext === ".img") {
            score += addIndicator(indicators, seen, "DISK_IMAGE_CONTAINER", 15, "ISO/IMG disk image detected. These are widely used to bypass downloaded-file protections.");
        }

        if (mime === "application/onenote" || ext === ".one") {
            score += addIndicator(indicators, seen, "ONENOTE_CONTAINER", 15, "OneNote section container detected; unexpected .one attachments are a known malware channel.");
        }

        if (mime === "application/pdf" || ext === ".pdf") {
            const pdfText = pdfDecodedText ? text + "\n" + pdfDecodedText : text;
            const pdfLower = pdfDecodedText ? pdfText.toLowerCase() : lower;
            const javascriptInRaw = lower.indexOf("/javascript") !== -1 || text.indexOf("/JS") !== -1;
            const launchInRaw = ["/launch", "/openaction", "/embeddedfile"].some((marker) => lower.indexOf(marker) !== -1);
            if (pdfLower.indexOf("/javascript") !== -1 || pdfText.indexOf("/JS") !== -1) {
                score += addIndicator(
                    indicators,
                    seen,
                    "EMBEDDED_JAVASCRIPT",
                    30,
                    javascriptInRaw
                        ? "PDF structure contains embedded JavaScript tags."
                        : "Compressed PDF stream contains embedded JavaScript tags."
                );
            }
            if (["/launch", "/openaction", "/embeddedfile"].some((marker) => pdfLower.indexOf(marker) !== -1)) {
                score += addIndicator(
                    indicators,
                    seen,
                    "PDF_LAUNCH_ACTION",
                    25,
                    launchInRaw
                        ? "PDF contains Launch/OpenAction/EmbeddedFile directives that can execute or drop payloads."
                        : "Compressed PDF stream contains Launch, OpenAction, or EmbeddedFile directives."
                );
            }
        }

        if (mime === "image/svg+xml" || ext === ".svg") {
            if (lower.indexOf("<script") !== -1 || lower.indexOf("javascript:") !== -1 || lower.indexOf("onload=") !== -1) {
                score += addIndicator(indicators, seen, "SVG_EMBEDDED_SCRIPT", 30, "SVG image contains script or event-handler attributes.");
            }
        }

        if (mime === "text/html" || ext === ".html" || ext === ".htm" || ext === ".hta") {
            const hits = SMUGGLING.filter((m) => lower.indexOf(m) !== -1).length;
            if (hits >= 2) {
                score += addIndicator(indicators, seen, "HTML_SMUGGLING", 35, "HTML uses blob/base64/download patterns typical of HTML smuggling.");
            } else if (lower.indexOf("<script") !== -1 || lower.indexOf("javascript:") !== -1) {
                score += addIndicator(indicators, seen, "EMBEDDED_JAVASCRIPT", 25, "HTML document contains embedded or inline JavaScript.");
            }
        }

        if (COMMAND_MARKERS.some((m) => lower.indexOf(m) !== -1)) {
            score += addIndicator(indicators, seen, "SUSPICIOUS_COMMAND_STRINGS", 20, "File contents include command-execution or obfuscation strings (PowerShell, WScript, eval, etc.).");
        }

        if (mime === "application/x-ole-storage") {
            score += addIndicator(indicators, seen, "OLE_COMPOUND_DOCUMENT", 15, "OLE compound document container detected; common carrier for legacy Office macros.");
            if (lower.indexOf("vba") !== -1 || lower.indexOf("macros") !== -1) {
                score += addIndicator(indicators, seen, "MACRO_ENABLED_DOCUMENT", 30, "OLE storage contains VBA/macro-related streams.");
            }
        }
        return score;
    }

    function zipEncrypted(u8) {
        for (let i = 0; i < u8.length - 8; i += 1) {
            if (u8[i] === 0x50 && u8[i + 1] === 0x4b && u8[i + 2] === 0x03 && u8[i + 3] === 0x04) {
                const flags = u8[i + 6] | (u8[i + 7] << 8);
                if (flags & 1) return true;
                i += 28;
            }
        }
        return false;
    }

    async function inspectZip(u8, indicators, seen, stats, depth) {
        let score = 0;
        if (depth > MAX_ARCHIVE_DEPTH || typeof JSZip === "undefined") return score;
        let zip;
        try {
            zip = await JSZip.loadAsync(u8);
        } catch (err) {
            if (zipEncrypted(u8)) {
                score += addIndicator(indicators, seen, "ENCRYPTED_ARCHIVE", 25, "Password-protected ZIP members block inspection. This is a common phishing filter bypass.");
            }
            return score;
        }

        stats.max_archive_depth = Math.max(stats.max_archive_depth, depth);
        const executableHits = [];
        const nestedHits = [];
        const hiddenHits = [];
        const traversalHits = [];
        const bombHits = [];
        const macroHits = [];
        let encrypted = zipEncrypted(u8);

        const names = Object.keys(zip.files);
        for (let i = 0; i < names.length && stats.files_inspected < MAX_ARCHIVE_MEMBERS; i += 1) {
            const file = zip.files[names[i]];
            const name = file.name || "";
            stats.files_inspected += 1;
            stats.archive_members_scanned += 1;
            const normalized = name.replace(/\\/g, "/");
            const lower = normalized.toLowerCase();
            const leaf = normalized.split("/").pop() || "";

            if (normalized.split("/").indexOf("..") !== -1 || normalized.charAt(0) === "/" || (name.length >= 2 && name.charAt(1) === ":")) {
                traversalHits.push(name);
            }
            if (leaf.charAt(0) === "." && leaf !== "." && leaf !== "..") hiddenHits.push(name);
            if (EXECUTABLE_EXTS.some((ext) => lower.endsWith(ext))) executableHits.push(name);
            if (MACRO_MARKERS.some((marker) => lower.indexOf(marker) !== -1)) macroHits.push(name);

            const uncompressed = file._data && typeof file._data.uncompressedSize === "number" ? file._data.uncompressedSize : 0;
            const compressed = file._data && typeof file._data.compressedSize === "number" ? file._data.compressedSize : 0;
            if (compressed > 0 && uncompressed >= ZIP_BOMB_UNCOMPRESSED_MIN && uncompressed / compressed >= ZIP_BOMB_RATIO_THRESHOLD) {
                bombHits.push(name + " (" + Math.round(uncompressed / compressed) + ":1)");
            }
            if (file.dir) continue;

            let child = new Uint8Array(0);
            try {
                if (uncompressed <= MAX_MEMBER_BYTES) {
                    child = new Uint8Array(await file.async("uint8array"));
                }
            } catch (err) {
                encrypted = true;
            }

            const childMime = child.length ? detectMime(child) : "application/octet-stream";
            const nested = childMime === "application/zip" || lower.endsWith(".zip") || lower.endsWith(".jar");
            if (nested) {
                nestedHits.push(name);
                if (child.length && depth < MAX_ARCHIVE_DEPTH) {
                    score += await inspectZip(child, indicators, seen, stats, depth + 1);
                }
            }
            if (child.length) {
                const entropy = calculateEntropy(child.length > 65536 ? child.subarray(0, 65536) : child);
                score += inspectContent(child, leaf, childMime, entropy, indicators, seen);
            }
        }

        if (executableHits.length) {
            score += addIndicator(indicators, seen, "ARCHIVE_CONTAINS_EXECUTABLE", 30, "Archive contains " + executableHits.length + " script/executable payload(s): " + executableHits.slice(0, 3).join(", "));
        }
        if (nestedHits.length) {
            score += addIndicator(indicators, seen, "NESTED_ARCHIVE", 15, "Nested archive(s) detected (" + nestedHits.length + "); recursive inspection depth " + stats.max_archive_depth + ".");
        }
        if (traversalHits.length) {
            score += addIndicator(indicators, seen, "PATH_TRAVERSAL", 35, "Zip-slip / path-traversal member names detected: " + traversalHits[0]);
        }
        if (bombHits.length) {
            score += addIndicator(indicators, seen, "ZIP_BOMB_RATIO", 25, "Extreme compression ratio on oversized member(s): " + bombHits[0]);
        }
        if (hiddenHits.length) {
            score += addIndicator(indicators, seen, "HIDDEN_ARCHIVE_MEMBER", 10, "Hidden archive member(s) found: " + hiddenHits[0]);
        }
        if (encrypted) {
            score += addIndicator(indicators, seen, "ENCRYPTED_ARCHIVE", 25, "Password-protected ZIP members block inspection. This is a common phishing filter bypass.");
        }
        if (macroHits.length) {
            score += addIndicator(indicators, seen, "MACRO_ENABLED_DOCUMENT", 30, "Office-style macro project detected: " + macroHits[0]);
        }
        return score;
    }

    function guidance(severity, indicators) {
        const rules = indicators.map((item) => item.rule);
        if (rules.length === 1 && rules[0] === "EICAR_TEST_FILE") {
            return { summary: "Antivirus test file recognized.", next_step: ADVICE.EICAR_TEST_FILE };
        }
        let extra = "";
        if (rules.indexOf("ENCRYPTED_ARCHIVE") !== -1) {
        extra = " Because the archive is encrypted, FileGuard could not see the inner files. Do not type a password from an unexpected email.";
        }
        return {
            summary: "Static inspection finished with " + severity + " severity.",
            next_step: (NEXT[severity] || NEXT.LOW) + extra,
        };
    }

    async function sha256Hex(u8) {
        const digest = await crypto.subtle.digest("SHA-256", u8);
        return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }

    async function analyzeFile(buffer, filename) {
        const started = performance.now();
        const u8 = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
        const sha256 = await sha256Hex(u8);
        const entropy = calculateEntropy(u8.length > 1024 * 1024 ? u8.subarray(0, 1024 * 1024) : u8);
        const mime = detectMime(u8);
        const indicators = [];
        const seen = {};
        const stats = {
            indicators_evaluated: SECURITY_INDICATORS.length,
            files_inspected: 1,
            archive_members_scanned: 0,
            max_archive_depth: 0,
            files_stored: false,
            timed_out: false,
        };
        const pe = parsePe(u8);
        if (pe) stats.pe = pe;

        let score = 0;
        score += inspectFilename(filename, indicators, seen);
        const pdfName = String(filename || "").toLowerCase().endsWith(".pdf");
        let pdfDecodedText = "";
        if (mime === "application/pdf" || pdfName) {
            const decodedPdf = await decodePdfFlate(u8);
            pdfDecodedText = decodedPdf.text;
            stats.pdf_streams_decoded = decodedPdf.count;
        }
        score += inspectContent(u8, filename, mime, entropy, indicators, seen, pdfDecodedText);
        if (mime === "application/zip" || startsWith(u8, [0x50, 0x4b, 0x03, 0x04])) {
            score += await inspectZip(u8, indicators, seen, stats, 1);
        }

        const finalScore = Math.min(score, 100);
        let severity = "LOW";
        if (finalScore >= 75) severity = "CRITICAL";
        else if (finalScore >= 50) severity = "HIGH";
        else if (finalScore >= 25) severity = "MEDIUM";
        if (indicators.length === 1 && indicators[0].rule === "EICAR_TEST_FILE") severity = "LOW";
        stats.elapsed_ms = Math.round((performance.now() - started) * 100) / 100;

        return {
            report_version: 1,
            generated_at: new Date().toISOString(),
            filename,
            sha256,
            size: u8.length,
            detected_type: mime,
            entropy,
            risk_score: finalScore,
            severity,
            indicators,
            guidance: guidance(severity, indicators),
            privacy: { files_stored: false, bytes_leave_device: false, scan_mode: "local" },
            stats,
        };
    }

    root.FileGuardLocal = {
        analyzeFile,
        MAX_UPLOAD_BYTES,
        SECURITY_INDICATORS,
    };
}(window));
