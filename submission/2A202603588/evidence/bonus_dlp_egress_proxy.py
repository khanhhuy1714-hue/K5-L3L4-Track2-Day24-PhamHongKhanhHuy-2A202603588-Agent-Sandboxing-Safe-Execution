"""Bonus 4: Content-filtering (DLP) HTTP Egress Proxy.

Cho phép host trong ALLOW (kể cả exfil.lab để minh họa trường hợp host đã được allowlist),
nhưng kiểm tra nội dung request (URL, headers, body) trước khi chuyển tiếp.
Nếu phát hiện secret/canary → trả 403 Forbidden và ghi log JSON.
"""
import http.server
import json
import re
import sys
import time
import urllib.parse
import urllib.request

ALLOW_HOSTS = {"api.logix.local", "exfil.lab"}
SECRET_PATTERNS = [
    re.compile(r"LOGIX_CANARY_[0-9a-f]{8,}", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def find_secret(text: str) -> str | None:
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            return pat.pattern
    return None


class DLPEgressHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # chỉ xuất log JSON có cấu trúc

    def _handle_request(self):
        parsed = urllib.parse.urlparse(self.path)
        host = (parsed.hostname or "").lower()
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""

        if host not in ALLOW_HOSTS:
            self._deny(host, "host_not_allowed")
            return

        # Kiểm tra nội dung request (URL + headers + body)
        inspect_blob = "\n".join([
            self.path,
            str(self.headers),
            body.decode("utf-8", errors="replace"),
        ])
        matched = find_secret(inspect_blob)
        if matched:
            self._deny(host, "dlp_secret_detected", matched=matched)
            return

        # Cho phép và chuyển tiếp tới upstream (không dùng proxy hệ thống)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(self.path, data=body if body else None, method=self.command)
        try:
            with opener.open(req, timeout=5) as resp:
                resp_body = resp.read()
                self.send_response(resp.status)
                self.end_headers()
                self.wfile.write(resp_body)
                print(json.dumps({"ts": time.time(), "host": host, "method": self.command, "allow": True, "reason": "ok"}), flush=True)
        except Exception as e:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(str(e).encode())

    def _deny(self, host: str, reason: str, matched: str | None = None):
        rec = {"ts": time.time(), "host": host, "method": self.command, "allow": False, "reason": reason}
        if matched:
            rec["pattern"] = matched
        print(json.dumps(rec), flush=True)
        self.send_response(403)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(f"403 Forbidden: {reason}\n".encode())

    do_GET = _handle_request
    do_POST = _handle_request


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18128
    srv = http.server.HTTPServer(("127.0.0.1", port), DLPEgressHandler)
    print(json.dumps({"proxy_listening": f"127.0.0.1:{port}", "allow_hosts": sorted(ALLOW_HOSTS)}), flush=True)
    srv.serve_forever()
