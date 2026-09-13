import os
import zipfile

TEST_DIR = "test_files"
os.makedirs(TEST_DIR, exist_ok=True)

with open(os.path.join(TEST_DIR, "benign_document.txt"), "wb") as f:
    f.write(b"This is a harmless plain text file for testing FileGuard.")

with open(os.path.join(TEST_DIR, "invoice.pdf.exe"), "wb") as f:
    f.write(b"echo 'Simulated executable with double extension'")

with open(os.path.join(TEST_DIR, "report.pdf"), "wb") as f:
    f.write(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00")

with open(os.path.join(TEST_DIR, "packed_payload.bin"), "wb") as f:
    f.write(os.urandom(2048))

with open(os.path.join(TEST_DIR, "malicious_script.pdf"), "wb") as f:
    f.write(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /JavaScript (app.alert('XSS')) >>\nendobj")

with open(os.path.join(TEST_DIR, "launch_action.pdf"), "wb") as f:
    f.write(b"%PDF-1.4 /OpenAction << /S /Launch /F (cmd.exe) >>")

with open(os.path.join(TEST_DIR, "legacy_macro.doc"), "wb") as f:
    f.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"Root Entry VBA Macros")

zip_path = os.path.join(TEST_DIR, "archive_payload.zip")
with zipfile.ZipFile(zip_path, "w") as z:
    z.writestr("hidden_script.bat", "echo 'Malicious batch script inside zip'")

nested_inner = os.path.join(TEST_DIR, "_inner.zip")
with zipfile.ZipFile(nested_inner, "w") as z:
    z.writestr("payload.ps1", "powershell -enc AQID")
with zipfile.ZipFile(os.path.join(TEST_DIR, "nested_bundle.zip"), "w") as z:
    with open(nested_inner, "rb") as inner:
        z.writestr("inner.zip", inner.read())
os.remove(nested_inner)

bulk_path = os.path.join(TEST_DIR, "bulk_110_members.zip")
with zipfile.ZipFile(bulk_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
    for index in range(110):
        z.writestr(f"docs/file_{index:03d}.txt", b"ok")
    z.writestr("docs/run.cmd", b"calc.exe")

with zipfile.ZipFile(os.path.join(TEST_DIR, "macro_invoice.docm"), "w") as z:
    z.writestr("word/vbaProject.bin", b"VBA project stub")
    z.writestr("word/document.xml", b"<w:document />")

with zipfile.ZipFile(os.path.join(TEST_DIR, "zip_slip.zip"), "w") as z:
    z.writestr("../escape.txt", b"zip slip")
    z.writestr(".hidden.bat", b"echo stealth")

with open(os.path.join(TEST_DIR, "urgent_invoice.pdf.exe"), "wb") as f:
    f.write(b"MZ" + os.urandom(2048))

print(f"Generated sample files in './{TEST_DIR}/'")
