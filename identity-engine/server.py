"""STIR identity engine: a stateless image service for the INTERNAL identity provider.

POST /v1/sanitize {"image"}                               -> {"ok", "image"}   the same picture, pixels only
POST /v1/analyze  {"front","back","selfie","challenge"}   -> {"ok", readings and similarity scores}
GET  /health                                              -> model versions

It keeps nothing: no database, no disk, no log of content. It decides nothing: STIR validates the
readings and decides. Every job runs in its own short-lived, resource-limited process (worker.py).
"""
import hmac
import json
import os
import resource
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 24 * 1024 * 1024
TIMEOUT = int(os.environ.get('IDENTITY_ENGINE_TIMEOUT_SECONDS', '40'))
SLOTS = threading.BoundedSemaphore(int(os.environ.get('IDENTITY_ENGINE_CONCURRENCY', '2')))
VERSIONS = {'engine': '1', 'detector': 'yunet-2023mar', 'recognizer': 'sface-2021dec', 'ocr': 'tesseract-5'}


def token():
    with open(os.environ.get('IDENTITY_ENGINE_TOKEN_FILE', '/run/secrets/identity_engine_token'), encoding='utf-8') as f:
        value = f.read().strip()
    if len(value) < 24:
        raise SystemExit('identity_engine_token is missing or too short')
    return value


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT, TIMEOUT))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(job):
    worker = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'worker.py')
    try:
        done = subprocess.run([sys.executable, '-I', worker], input=json.dumps(job).encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=TIMEOUT, preexec_fn=limits, check=False)
        if done.returncode == 0:
            return json.loads(done.stdout)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'code': 'PROCESSING_TIMEOUT'}
    except ValueError:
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
        if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + self.secret):
            return self.answer(401, {'ok': False, 'code': 'UNAUTHORIZED'})
        length = int(self.headers.get('Content-Length') or 0)
        if not 0 < length <= MAX_BODY:
            return self.answer(413, {'ok': False, 'code': 'TOO_LARGE'})
        try:
            sent = json.loads(self.rfile.read(length))
            job = {key: sent[key] for key in ('image', 'front', 'back', 'selfie', 'challenge') if isinstance(sent.get(key), str)}
        except (ValueError, AttributeError):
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


if __name__ == '__main__':
    Handler.secret = token()
    if not run({'op': 'check'}).get('ok'):
        raise SystemExit('The models or the text reader cannot be used')
    ThreadingHTTPServer(('0.0.0.0', 8097), Handler).serve_forever()
