#!/usr/bin/env python3
"""Offline loopback security tests for fatext update / self-update (fail-closed Ed25519 + rollback)."""
from __future__ import annotations

import http.server
import json
import os
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

BIN = Path(__file__).resolve().parents[1] / "build" / "fatext"


def fake_macho_arm64(fill: int) -> bytes:
    hdr = struct.pack("<II", 0xFEEDFACF, 0x0100000C)
    return hdr + bytes([fill]) * 120


def fake_elf_x64(fill: int) -> bytes:
    return b"\x7fELF" + b"\x00" * 14 + struct.pack("<H", 62) + bytes([fill]) * 108


def fake_native_bin(fill: int) -> bytes:
    import platform
    s, m = platform.system().lower(), platform.machine().lower()
    if s == "darwin":
        return fake_macho_arm64(fill) if "arm" in m else struct.pack("<II", 0xFEEDFACF, 0x01000007) + bytes([fill]) * 120
    return fake_elf_x64(fill)


def main() -> int:
    assert BIN.is_file(), f"missing {BIN}"
    sums = ("a" * 64) + "  fatext-v9.9.9-macos-arm64.tar.gz\n"
    bad_sig = "AAAA" * 22
    well_known_bad = json.dumps({"latest_cli_version": "9.9.9", "official_release_key_fp": "SHA256:BOGUS"}).encode()
    well_known_ok = json.dumps({"latest_cli_version": "9.9.9", "official_release_key_fp": "SHA256:s8diHkv3wVKhSxvoB+SNb3IJaZ7BNMVEsxtyt/uFTD0="}).encode()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in ("/latest", "/nosig/latest"):
                body, ct = b'{"tag_name":"v9.9.9"}', "application/json"
            elif self.path in ("/download/v9.9.9/SHA256SUMS", "/nosig/download/v9.9.9/SHA256SUMS"):
                body, ct = sums.encode(), "text/plain"
            elif self.path == "/download/v9.9.9/SHA256SUMS.sig":
                body, ct = bad_sig.encode(), "text/plain"
            elif self.path == "/badsite/.well-known/fatext.json":
                body, ct = well_known_bad, "application/json"
            elif self.path == "/oksite/.well-known/fatext.json":
                body, ct = well_known_ok, "application/json"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory(prefix="fatext-upd-test-") as td:
            # 1. Version & help
            v = subprocess.check_output([str(BIN), "version"], text=True)
            assert "2.4.0" in v, v
            h = subprocess.check_output([str(BIN), "self-update", "--help"], text=True)
            assert "rollback" in h, h

            # 2. Remote insecure HTTP refused
            r_http = subprocess.run([str(BIN), "self-update", "--mirror", "http://evil.example/rel"], capture_output=True, text=True)
            assert r_http.returncode != 0 and "insecure" in (r_http.stdout + r_http.stderr).lower(), r_http.stdout + r_http.stderr

            # 3. Missing .sig fails closed
            r_nosig = subprocess.run([str(BIN), "self-update", "--mirror", f"{base}/nosig", "--install-dir", td], capture_output=True, text=True)
            assert r_nosig.returncode != 0 and "signature" in (r_nosig.stdout + r_nosig.stderr).lower(), r_nosig.stdout + r_nosig.stderr

            # 4. Invalid Ed25519 .sig fails closed
            r_badsig = subprocess.run([str(BIN), "self-update", "--mirror", base, "--install-dir", td], capture_output=True, text=True)
            assert r_badsig.returncode != 0 and "ed25519" in (r_badsig.stdout + r_badsig.stderr).lower(), r_badsig.stdout + r_badsig.stderr

            # 5. Discovery fingerprint pinning
            r_bfp = subprocess.run([str(BIN), "update", "--check", "--site", f"{base}/badsite"], capture_output=True, text=True)
            assert r_bfp.returncode != 0, r_bfp.stdout + r_bfp.stderr
            ok_out = subprocess.check_output([str(BIN), "update", "--check", "--site", f"{base}/oksite"], text=True)
            oj = json.loads(ok_out)
            assert oj["ok"] is True and oj["update_available"] is True and oj["latest_version"] == "9.9.9", oj

            # 6. Rollback restores .prev bit-for-bit and emits Contract v1 JSON
            dst = Path(td) / "fatext"
            old_b = fake_native_bin(0x41)
            new_b = fake_native_bin(0x5A)
            dst.write_bytes(new_b)
            (Path(td) / "fatext.prev").write_bytes(old_b)
            rb_out = subprocess.check_output([str(BIN), "self-update", "--rollback", "--install-dir", td], text=True)
            rj = json.loads(rb_out)
            assert rj["ok"] is True and rj["rolled_back"] is True and dst.read_bytes() == old_b, rj

        print("[FATEXT SELF-UPDATE TESTS] PASS (6/6)")
        return 0
    finally:
        srv.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
