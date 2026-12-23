"""Runs inside the image (docker build --target test): real OCR and real face models on synthetic
specimens. The faces are public-domain NASA portraits fetched at build time, never committed."""
import base64
import ctypes
import http.client
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import cv2
import numpy as np

import specimen
import worker

A1, A2, B = (worker.shrink(cv2.imread(f'/app/faces/{n}.jpg'), 1000) for n in ('a1', 'a2', 'b'))
DNI = specimen.dni(12345678)


def b64(image, quality=90):
    return base64.b64encode(cv2.imencode('.jpg', image, [cv2.IMWRITE_JPEG_QUALITY, quality])[1].tobytes()).decode()


def analyze(front, back=None, selfie=None, challenge=None):
    return worker.analyze({k: b64(v) for k, v in dict(front=front, back=back, selfie=selfie, challenge=challenge).items() if v is not None})


def flat(result):
    return [''.join(lines) for lines in result['document']['mrz']]


class Cage(unittest.TestCase):
    """A job taken over by a hostile file: what it leaves behind, and what it can see."""
    def hostile(self, worker_code):
        folder = tempfile.mkdtemp()
        shutil.copy('server.py', folder)
        with open(folder + '/worker.py', 'w') as f:
            f.write(worker_code)
        spec = importlib.util.spec_from_file_location('hostile_server', folder + '/server.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)
        return module

    def test_nothing_a_job_leaves_running_outlives_it(self):
        server = self.hostile("""
import os, sys, time
sys.stdin.read()
for escape in range(3):
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            os.close(1)
            time.sleep(600)
        os._exit(0)
time.sleep(0.3)
print('{"ok": true}')
""")
        before = set(server.parents())
        self.assertEqual(server.run({'op': 'sanitize'}), {'ok': True})
        self.assertEqual(server.strays(), [])
        self.assertEqual({p for p in server.parents() if p not in before}, set())

    def test_a_job_that_hangs_floods_or_dies_is_ended(self):
        for code, expected in (("import time; time.sleep(600)", 'PROCESSING_TIMEOUT'), ("import os; os.abort()", 'ENGINE_ERROR'), ("print('x' * 30_000_000)", 'ENGINE_ERROR'), ("print('not json')", 'ENGINE_ERROR'),
                               ("open('/tmp/kept', 'w').write('a face')", 'ENGINE_ERROR')):
            server = self.hostile(code)
            server.TIMEOUT = 3
            self.assertEqual(server.run({'op': 'analyze'})['code'], expected, code)
            self.assertEqual(server.strays(), [])
        self.assertFalse(os.path.exists('/tmp/kept') and os.path.getsize('/tmp/kept'), 'a job cannot write a file')


class Engine(unittest.TestCase):
    def test_reads_an_id_card_and_matches_its_holder_in_another_picture(self):
        front, back = specimen.id_card(A1, DNI)
        result = analyze(front, back, A2, specimen.turned(A2, 1))
        self.assertTrue(any(DNI in text and 'ERIKSSON' in text for text in flat(result)), result['document'])
        self.assertIn(DNI, result['document']['tokens'])
        print('same person', result['documentSelfie'], 'challenge', result['selfieChallenge'], result['selfie'], result['challenge'])
        self.assertGreater(result['documentSelfie'], 0.42)
        self.assertGreater(result['selfieChallenge'], 0.42)
        self.assertLess(abs(result['selfie']['yaw']), 0.2)
        self.assertGreater(result['challenge']['yaw'] - result['selfie']['yaw'], 0.15)

    def test_the_other_side_turns_the_other_way(self):
        _, left = worker.faces(specimen.turned(A2, 1)); _, right = worker.faces(specimen.turned(A2, -1))
        self.assertGreater(worker.yaw(left[0]), 0.12); self.assertLess(worker.yaw(right[0]), -0.12)

    def test_reads_a_passport_even_upside_down(self):
        page = specimen.passport(A1)
        for image in (page, cv2.rotate(page, cv2.ROTATE_180)):
            self.assertTrue(any('L898902C3' in text for text in flat(analyze(image))))

    def test_another_person_does_not_match(self):
        front, back = specimen.id_card(A1, DNI)
        result = analyze(front, back, B)
        print('other person', result['documentSelfie'])
        self.assertLess(result['documentSelfie'], 0.30)

    def test_no_face_and_two_faces_are_reported_not_guessed(self):
        front, back = specimen.id_card(A1, DNI)
        blank = np.full((600, 600, 3), 200, np.uint8)
        self.assertEqual(analyze(front, back, blank)['selfie'], {'faces': 0})
        self.assertIsNone(analyze(front, back, blank)['documentSelfie'])
        height = min(A2.shape[0], B.shape[0])
        self.assertEqual(analyze(front, back, np.hstack([A2[:height], B[:height]]))['selfie']['faces'], 2)

    def test_no_embedding_leaves_the_worker(self):
        front, back = specimen.id_card(A1, DNI)
        text = json.dumps(analyze(front, back, A2, A2))
        self.assertNotRegex(text, r'\[\s*-?\d+\.\d+\s*,')

    def test_sanitize_drops_metadata_and_appended_payloads(self):
        raw = base64.b64decode(b64(A2))
        exif = b'Exif\x00\x00' + b'GPS-SECRET-LOCATION'
        dirty = raw[:2] + b'\xff\xe1' + (len(exif) + 2).to_bytes(2, 'big') + exif + raw[2:] + b'<script>alert(1)</script>PK\x03\x04'
        clean = base64.b64decode(worker.sanitize({'image': base64.b64encode(dirty).decode()})['image'])
        self.assertEqual(clean[:3], b'\xff\xd8\xff')
        for leak in (b'GPS-SECRET', b'<script>', b'PK\x03\x04', b'Exif'):
            self.assertNotIn(leak, clean)
        self.assertLessEqual(max(worker.decode(base64.b64encode(clean).decode()).shape), 2000)

    def test_the_same_pixels_give_the_same_file_whatever_surrounds_them(self):
        """What lets STIR notice a selfie sent twice with other bytes around it."""
        raw = base64.b64decode(b64(A2))
        comment = raw[:2] + b'\xff\xfe\x00\x08random' + raw[2:]
        png = cv2.imencode('.png', worker.decode(base64.b64encode(raw).decode()))[1].tobytes()
        clean = {worker.sanitize({'image': base64.b64encode(sent).decode()})['image'] for sent in (raw, raw + os.urandom(16), comment, png)}
        self.assertEqual(len(clean), 1)

    def test_only_two_decoders_ever_run(self):
        image = np.zeros((400, 400, 3), np.uint8)
        for kind in ('.tiff', '.bmp', '.webp', '.ppm'):
            with self.assertRaises(worker.Refused):
                worker.sanitize({'image': base64.b64encode(cv2.imencode(kind, image)[1].tobytes()).decode()})

    def test_malformed_and_tiny_images_are_refused(self):
        for content, code in ((b'not an image', 'IMAGE_UNREADABLE'), (b'\xff\xd8\xff' + os.urandom(500), 'IMAGE_UNREADABLE'),
                              (cv2.imencode('.png', np.zeros((20, 20, 3), np.uint8))[1].tobytes(), 'IMAGE_TOO_SMALL')):
            with self.assertRaises(worker.Refused) as refused:
                worker.sanitize({'image': base64.b64encode(content).decode()})
            self.assertEqual(str(refused.exception), code)


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write('t' * 40)
        cls.process = subprocess.Popen([sys.executable, 'server.py'], env={**os.environ, 'IDENTITY_ENGINE_TOKEN_FILE': f.name})
        for _ in range(50):
            try:
                if cls.call('GET', '/health')[0] == 200:
                    return
            except OSError:
                time.sleep(0.2)
        raise AssertionError('server did not start')

    @classmethod
    def tearDownClass(cls):
        cls.process.kill()

    @staticmethod
    def call(method, path, body=None, token='t' * 40):
        connection = http.client.HTTPConnection('127.0.0.1', 8097, timeout=90)
        connection.request(method, path, None if body is None else json.dumps(body), {'Authorization': 'Bearer ' + token})
        response = connection.getresponse()
        return response.status, json.loads(response.read())

    def test_a_token_is_required_and_paths_are_closed(self):
        self.assertEqual(self.call('POST', '/v1/sanitize', {'image': b64(A2)}, 'wrong')[0], 401)
        self.assertEqual(self.call('GET', '/../etc/passwd')[0], 404)
        self.assertEqual(self.call('POST', '/v1/sanitize', {'front': 'x'})[0], 400)

    def test_its_memory_is_closed_to_its_own_user(self):
        with self.assertRaises(PermissionError):
            open(f'/proc/{self.process.pid}/environ', 'rb').read()

    def test_damaged_files_never_take_it_down(self):
        random.seed(7)
        good = [base64.b64decode(b64(A2)), cv2.imencode('.png', worker.shrink(A2, 500))[1].tobytes()]
        for n in range(30):
            damaged = bytearray(good[n % 2])
            for _ in range(random.randrange(1, 40)):
                damaged[random.randrange(8, len(damaged))] = random.randrange(256)
            status, _ = self.call('POST', '/v1/sanitize', {'image': base64.b64encode(bytes(damaged[:random.randrange(200, len(damaged))])).decode()})
            self.assertIn(status, (200, 422))
        for body in ([], 'x', {'image': 5}, {'image': '%%%'}, {'image': ''}):
            self.assertIn(self.call('POST', '/v1/sanitize', body)[0], (400, 422))
        for length in ('-1', '1e9', '99999999999999999999', 'x'):
            connection = http.client.HTTPConnection('127.0.0.1', 8097, timeout=10)
            connection.request('POST', '/v1/sanitize', b'', {'Authorization': 'Bearer ' + 't' * 40, 'Content-Length': length})
            self.assertEqual(connection.getresponse().status, 413)
        self.assertEqual(self.call('GET', '/health')[0], 200)

    def test_jobs_run_in_a_limited_process(self):
        status, answer = self.call('POST', '/v1/sanitize', {'image': b64(A2)})
        self.assertEqual((status, answer['ok']), (200, True))
        front, back = specimen.id_card(A1, DNI)
        started = time.time()
        status, answer = self.call('POST', '/v1/analyze', {'front': b64(front), 'back': b64(back), 'selfie': b64(A2), 'challenge': b64(specimen.turned(A2, 1))})
        print('analyze seconds', round(time.time() - started, 1))
        self.assertEqual(status, 200, answer)
        self.assertGreater(answer['documentSelfie'], 0.42)
        bomb = cv2.imencode('.png', np.zeros((9000, 9000, 1), np.uint8))[1].tobytes()  # 81 Mpx in a few KB
        status, answer = self.call('POST', '/v1/sanitize', {'image': base64.b64encode(bomb).decode()})
        self.assertEqual((status, answer['code']), (422, 'IMAGE_UNREADABLE'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
