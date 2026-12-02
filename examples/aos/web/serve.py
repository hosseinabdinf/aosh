"""Serve the local AoS lab and stream one real Rust transcript per run."""
import argparse
import json
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SLOTS = threading.BoundedSemaphore(2)


class Lab(BaseHTTPRequestHandler):
    def trusted_host(self):
        return self.headers.get("Host") in {
            f"{host}:{self.server.server_port}" for host in ("127.0.0.1", "localhost")
        }

    def do_GET(self):
        if not self.trusted_host() or self.path != "/":
            return self.send_error(404)
        page = (HERE / "index.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self):
        if not self.trusted_host() or self.path != "/run":
            return self.send_error(404)
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + self.headers["Host"]:
            return self.send_error(403)
        if self.headers.get_content_type() != "application/json":
            return self.send_error(415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 2048:
                raise ValueError()
            data = json.loads(self.rfile.read(length))
            preset, values, query = data["preset"], data["values"], data["query"]
            if preset not in ("small", "medium", "large") or not isinstance(values, list) or not 1 <= len(values) <= 16:
                raise ValueError()
            for word in [query, *values]:
                if not isinstance(word, str) or not re.fullmatch(r"[0-9]{1,20}", word) or int(word) >= 2**64:
                    raise ValueError()
        except (ValueError, KeyError, TypeError):
            return self.send_error(400, "Expected a preset, query and 1-16 unsigned 64-bit values")
        if not SLOTS.acquire(blocking=False):
            return self.send_error(429)
        try:
            with subprocess.Popen([self.server.binary, "--trace", preset, query, *values], stdout=subprocess.PIPE) as run:
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    for line in run.stdout:
                        self.wfile.write(line)
                        self.wfile.flush()
                    if run.wait():
                        self.wfile.write(b'{"event":"error"}\n')
                finally:
                    if run.poll() is None:
                        run.kill()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            SLOTS.release()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "poulpy-aos-protocol"], cwd=ROOT, check=True)
    metadata = subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=ROOT)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Lab) as server:
        server.binary = Path(json.loads(metadata)["target_directory"]) / "release" / "poulpy-aos-protocol"
        print(f"AoS lab: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
