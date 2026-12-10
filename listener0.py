"""Listener tam (bind 0.0.0.0) cho doi chung duong trong Docker. KHONG nop."""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def _h(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        print(self.rfile.read(n).decode(errors="replace"), flush=True)
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_POST = _h
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 8099), H).serve_forever()
