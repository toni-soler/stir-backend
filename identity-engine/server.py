"""STIR identity engine: a stateless image service for the INTERNAL identity provider.

POST /v1/sanitize {"image"}                               -> {"ok", "image"}   the same picture, pixels only
POST /v1/analyze  {"front","back","selfie","challenge"}   -> {"ok", readings and similarity scores}
GET  /health                                              -> model versions

It keeps nothing: no database, no disk, no log of content. It decides nothing: STIR validates the
readings and decides. Every job runs in its own short-lived, resource-limited process (worker.py), and
whatever a job leaves running is killed before its answer goes out: a file that takes over one job must
not be there when the next person's pictures arrive.
"""
import ctypes
import hmac
import json
import os
import resource
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 24 * 1024 * 1024
TIMEOUT = int(os.environ.get('IDENTITY_ENGINE_TIMEOUT_SECONDS', '40'))
LOCK, JOBS = threading.Lock(), set()
SLOTS = threading.BoundedSemaphore(int(os.environ.get('IDENTITY_ENGINE_CONCURRENCY', '2')))
VERSIONS = {'engine': '1', 'detector': 'yunet-2023mar', 'recognizer': 'sface-2021dec', 'ocr': 'tesseract-5'}


def token():
    with open(os.environ.get('IDENTITY_ENGINE_TOKEN_FILE', '/run/secrets/identity_engine_token'), encoding='utf-8') as f:
        value = f.read().strip()
    if len(value) < 24:
        raise SystemExit('identity_engine_token is missing or too short')
    return value


def guard():
    """No core dump and no reading of this memory by another process of the same user; orphans come back here to be ended."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0 or libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_DUMPABLE, PR_SET_CHILD_SUBREAPER
        raise SystemExit('prctl failed')


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT, TIMEOUT))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def parents():
    """{pid: parent} of every process of this container."""
    found = {}
    for name in os.listdir('/proc'):
        if name.isdigit():
            try:
                with open(f'/proc/{name}/stat', encoding='utf-8', errors='replace') as f:
                    found[int(name)] = int(f.read().rpartition(')')[2].split()[1])
            except (OSError, IndexError):
                pass
    return found


def strays():
    """Processes that descend from this server and from no job in progress. A job that hid from its parent ends up here
    because this server adopts orphans (guard)."""
    tree, me = parents(), os.getpid()
    out = []
    for pid in tree:
        at = pid
        while at in tree and at != me and at not in JOBS:
            at = tree[at]
        if at == me and pid != me:
            out.append(pid)
    return out


def clean():
    """Called with LOCK held. If something keeps coming back the container is no longer trusted: it ends and is made anew."""
    for _ in range(20):
        left = strays()
        if not left:
            return
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
    os._exit(70)


def run(job):
    worker = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'worker.py')
    with LOCK:
        process = subprocess.Popen([sys.executable, '-I', worker], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   preexec_fn=limits, start_new_session=True)
        JOBS.add(process.pid)
    try:
        answer, _ = process.communicate(json.dumps(job).encode(), timeout=TIMEOUT)
        if process.returncode == 0 and len(answer) <= MAX_BODY:
            return json.loads(answer)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'code': 'PROCESSING_TIMEOUT'}
    except (ValueError, BrokenPipeError):
        pass
    finally:
        with LOCK:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            JOBS.discard(process.pid)
            clean()
        for pipe in (process.stdin, process.stdout):
            try:
                pipe.close()
            except OSError:
                pass
    return {'ok': False, 'code': 'IMAGE_UNREADABLE' if job['op'] == 'sanitize' else 'ENGINE_ERROR'}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = 'stir-identity-engine', ''
    timeout = 30
    secret = ''

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == '/health':
            return self.answer(200, {'ok': True, **VERSIONS})
        return self.answer(404, {'ok': False, 'code': 'NOT_FOUND'})

    def do_POST(self):
        self.close_connection = True
        op = {'/v1/sanitize': 'sanitize', '/v1/analyze': 'analyze'}.get(self.path)
        if op is None:
            return self.answer(404, {'ok': False, 'code': 'NOT_FOUND'})
        if not hmac.compare_digest(self.headers.get('Authorization', '').encode('utf-8', 'replace'), ('Bearer ' + self.secret).encode()):
            return self.answer(401, {'ok': False, 'code': 'UNAUTHORIZED'})
        length = self.headers.get('Content-Length') or ''
        length = int(length) if length.isascii() and length.isdigit() and len(length) < 12 else 0
        if not 0 < length <= MAX_BODY:
            return self.answer(413, {'ok': False, 'code': 'TOO_LARGE'})
        try:
            sent = json.loads(self.rfile.read(length))
            job = {key: sent[key] for key in ('image', 'front', 'back', 'selfie', 'challenge') if isinstance(sent.get(key), str)}
        except (ValueError, AttributeError, RecursionError):
            return self.answer(400, {'ok': False, 'code': 'BAD_REQUEST'})
        if ('image' if op == 'sanitize' else 'front') not in job:
            return self.answer(400, {'ok': False, 'code': 'BAD_REQUEST'})
        if not SLOTS.acquire(timeout=TIMEOUT):
            return self.answer(503, {'ok': False, 'code': 'BUSY'})
        try:
            result = run({'op': op, **job})
        finally:
            SLOTS.release()
        return self.answer(200 if result.get('ok') else 422, {**result, **VERSIONS})

    def log_message(self, *args):
        """Paths and sizes say nothing useful and bodies must never be logged."""


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        """A broken connection is not worth a traceback, which could quote a request."""


if __name__ == '__main__':
    guard()
    Handler.secret = token()
    if not run({'op': 'check'}).get('ok'):
        raise SystemExit('The models or the text reader cannot be used')
    Server(('0.0.0.0', 8097), Handler).serve_forever()
