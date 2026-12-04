"""Serve the local AoS lab and stream one real Rust transcript per run."""
import argparse
import json
import os
import re
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SLOTS = threading.BoundedSemaphore(2)
DNA_SLOTS = threading.BoundedSemaphore(4)
DNA_TIMEOUT = 300
DNA_LOCK = threading.Lock()
DNA_SESSIONS = {}
PAGES = {"/": "index.html", "/dna": "dna.html", "/dna.js": "dna.js"}
DNA_ACTIONS = ("/dna/encrypt", "/dna/decrypt", "/dna/discard")


def valid_word(word):
    return isinstance(word, str) and re.fullmatch(r"[0-9]{1,20}", word) and int(word) < 2**64


def valid_vector(preset, values):
    return (
        preset in ("small", "medium", "large")
        and isinstance(values, list)
        and 1 <= len(values) <= 16
        and all(valid_word(word) for word in values)
    )


def stop_dna_worker(process):
    try:
        if process is not None:
            process.kill()
            process.wait()
            process.stdin.close()
            process.stdout.close()
    finally:
        DNA_SLOTS.release()


def take_dna_worker(token):
    with DNA_LOCK:
        session = DNA_SESSIONS.pop(token, None)
    if session is None:
        return None
    process, timer = session
    timer.cancel()
    return process


def expire_dna_session(token):
    process = take_dna_worker(token)
    if process is not None:
        stop_dna_worker(process)


class Lab(BaseHTTPRequestHandler):
    def trusted_host(self):
        return self.headers.get("Host") in {
            f"{host}:{self.server.server_port}" for host in ("127.0.0.1", "localhost")
        }

    def do_GET(self):
        name = PAGES.get(self.path)
        if not self.trusted_host() or name is None:
            return self.send_error(404)
        content = (HERE / name).read_bytes()
        content_type = "text/javascript" if name.endswith(".js") else "text/html"
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        if not self.trusted_host() or (self.path != "/run" and self.path not in DNA_ACTIONS):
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
            if not isinstance(data, dict):
                raise ValueError()
        except ValueError:
            return self.send_error(400, "Expected a JSON object")
        if self.path in DNA_ACTIONS:
            try:
                self.dna_action(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        try:
            preset, values, query = data["preset"], data["values"], data["query"]
            if not valid_vector(preset, values) or not valid_word(query):
                raise ValueError()
        except (ValueError, KeyError):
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

    def send_json(self, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def dna_action(self, data):
        if self.path == "/dna/encrypt":
            return self.encrypt_dna(data.get("preset"), data.get("values"))
        token = data.get("session")
        if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
            return self.send_error(400, "Expected a DNA session")
        query = data.get("query")
        if self.path == "/dna/decrypt" and not valid_word(query):
            return self.send_error(400, "Expected an unsigned 64-bit query")
        process = take_dna_worker(token)
        if process is None:
            return self.send_error(410, "Encrypted selection expired")
        try:
            if self.path == "/dna/discard":
                result = {}
            else:
                output, _ = process.communicate(f"{query}\n", timeout=30)
                if process.returncode:
                    return self.send_error(500, "AoS decryption failed")
                result = json.loads(output)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return self.send_error(500, "AoS decryption failed")
        finally:
            stop_dna_worker(process)
        self.send_json(result)

    def encrypt_dna(self, preset, values):
        if not valid_vector(preset, values):
            return self.send_error(400, "Expected a preset and 1-16 encoded DNA windows")
        if not DNA_SLOTS.acquire(blocking=False):
            return self.send_error(429, "All DNA sessions are in use")
        process = None
        stored = False
        try:
            process = subprocess.Popen(
                [self.server.binary, "--dna-session", preset],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8",
            )
            process.stdin.write(json.dumps(values) + "\n")
            process.stdin.flush()
            result = json.loads(process.stdout.readline())
            if result.get("event") != "encrypted":
                return self.send_error(500, "AoS encryption failed")
            token = secrets.token_hex(16)
            timer = threading.Timer(DNA_TIMEOUT, expire_dna_session, args=(token,))
            timer.daemon = True
            with DNA_LOCK:
                DNA_SESSIONS[token] = (process, timer)
                stored = True
                timer.start()
        except (OSError, ValueError):
            return self.send_error(500, "AoS encryption failed")
        finally:
            if not stored:
                stop_dna_worker(process)
        try:
            self.send_json({"session": token, "bytes": result["bytes"]})
        except (BrokenPipeError, ConnectionResetError):
            expire_dna_session(token)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "poulpy-aos-protocol"], cwd=ROOT, check=True)
    metadata = subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=ROOT)
    executable = "poulpy-aos-protocol.exe" if os.name == "nt" else "poulpy-aos-protocol"
    with ThreadingHTTPServer(("127.0.0.1", args.port), Lab) as server:
        server.binary = Path(json.loads(metadata)["target_directory"]) / "release" / executable
        print(f"AoS lab: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
