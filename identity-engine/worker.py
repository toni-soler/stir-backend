"""One image job, one process. Reads a JSON job on stdin, writes a JSON answer on stdout, exits.

Images are hostile input: they are decoded only here, in a process with a CPU and memory limit that
the server kills on timeout, inside a container without network, database, secrets or a writable disk.
Nothing is written to disk by this code and nothing about the content is ever logged. Face features
exist only inside this process: what leaves it is a similarity number, never an embedding.
"""
import base64
import ctypes
import json
import os
import re
import subprocess
import sys



def unreadable():
    """No core dump, and no other process of this user may read this one's memory: another job may hold somebody else's face."""
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE
        raise SystemExit('prctl failed')


MAX_PIXELS = 40_000_000
os.environ['OPENCV_IO_MAX_IMAGE_PIXELS'] = str(MAX_PIXELS)
os.environ.setdefault('OMP_THREAD_LIMIT', '1')

import cv2  # noqa: E402  (the pixel limit must be set before OpenCV loads)
import numpy as np  # noqa: E402

cv2.setNumThreads(1)
MODELS = os.environ.get('IDENTITY_MODELS', '/app/models')
MAX_SIDE = 2000
MRZ_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<'


class Refused(Exception):
    """A job refused with a stable code; never carries content."""


def decode(b64):
    raw = base64.b64decode(b64, validate=True)
    # OpenCV would try any of its dozen decoders; only two are ever meant to run.
    if not raw.startswith((b'\xff\xd8\xff', b'\x89PNG\r\n\x1a\n')):
        raise Refused('IMAGE_UNREADABLE')
    image = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)  # applies EXIF orientation, drops the metadata
    if image is None:
        raise Refused('IMAGE_UNREADABLE')
    height, width = image.shape[:2]
    if min(height, width) < 200:
        raise Refused('IMAGE_TOO_SMALL')
    return image


def shrink(image, side):
    scale = side / max(image.shape[:2])
    return image if scale >= 1 else cv2.resize(image, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)


def sanitize(job):
    """Pixels only: decode, bound the size, encode again. Metadata, trailers and polyglot payloads do not survive."""
    ok, out = cv2.imencode('.jpg', shrink(decode(job['image']), MAX_SIDE), [cv2.IMWRITE_JPEG_QUALITY, 92])
    if not ok:
        raise Refused('IMAGE_UNREADABLE')
    return {'image': base64.b64encode(out.tobytes()).decode()}


# --- faces ---
_detector = _recognizer = None


def faces(image):
    global _detector
    small = shrink(image, 1000)
    if _detector is None:
        _detector = cv2.FaceDetectorYN.create(f'{MODELS}/yunet.onnx', '', (320, 320), 0.8, 0.3, 50)
    _detector.setInputSize((small.shape[1], small.shape[0]))
    _, found = _detector.detect(small)
    found = [] if found is None else sorted(found, key=lambda f: -(f[2] * f[3]))
    return small, found


def feature(image, face):
    global _recognizer
    if _recognizer is None:
        _recognizer = cv2.FaceRecognizerSF.create(f'{MODELS}/sface.onnx', '')
    return _recognizer.feature(_recognizer.alignCrop(image, face)).copy()


def yaw(face):
    """Nose offset from the middle of the eyes, in eye distances. Positive: the person turned to their own left
    (the nose moves to the right of an unmirrored picture). A coarse pose, not an anti-spoofing measure."""
    right_eye, left_eye, nose = face[4:6], face[6:8], face[8:10]
    axis = left_eye - right_eye
    return float(np.dot(nose - (right_eye + left_eye) / 2, axis) / max(float(np.dot(axis, axis)), 1e-6))


def person(image):
    """(summary, feature) of the one prominent face; a second face of comparable size makes it ambiguous."""
    small, found = faces(image)
    prominent = [f for f in found if f[2] * f[3] >= 0.25 * found[0][2] * found[0][3]] if found else []
    summary = {'faces': len(prominent)}
    if len(prominent) != 1:
        return summary, None
    summary['yaw'] = round(yaw(prominent[0]), 4)
    return summary, feature(small, prominent[0])


def similarity(a, b):
    if a is None or b is None:
        return None
    return round(float(_recognizer.match(a, b, cv2.FaceRecognizerSF_FR_COSINE)), 4)


# --- text ---
def tesseract(gray, *options):
    ok, png = cv2.imencode('.png', gray)
    done = subprocess.run(['tesseract', 'stdin', 'stdout', '-l', 'eng', *options], input=png.tobytes(),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=False)
    return done.stdout.decode('utf-8', 'replace').upper()


def mrz_lines(text):
    lines = [re.sub(r'[^A-Z0-9<]', '', line.replace('«', '<<')) for line in text.splitlines()]
    return [line for line in lines if 26 <= len(line) <= 50 and ('<' in line or sum(c.isdigit() for c in line) > 8)]


def mrz(image):
    """Every plausible reading of the machine-readable zone. The caller validates the check digits and picks one."""
    readings = []
    gray = cv2.cvtColor(shrink(image, 1800), cv2.COLOR_BGR2GRAY)
    for quarter in range(4):
        turned = np.rot90(gray, quarter).copy()
        height = turned.shape[0]
        for top in (0.55, 0.0):
            area = turned[int(height * top):, :]
            candidates = []
            # Tesseract drops or adds a character now and then, and a different one at each size: several readings, one of
            # which passes the check digits, are worth more than one careful reading.
            for width in (1800, 1300, 2300):
                scale = width / area.shape[1]
                sized = cv2.resize(area, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC if scale > 1 else cv2.INTER_AREA)
                flat = cv2.divide(sized, cv2.GaussianBlur(sized, (0, 0), 25), scale=255)
                candidates += [flat, cv2.threshold(flat, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]]
            for candidate in candidates:
                lines = mrz_lines(tesseract(candidate, '--psm', '6', '-c', f'tessedit_char_whitelist={MRZ_CHARS}',
                                            '-c', 'load_system_dawg=0', '-c', 'load_freq_dawg=0'))
                if len(lines) >= 2 and lines not in readings:
                    readings.append(lines[-6:])
        if any('<<' in line for lines in readings for line in lines):
            break
    return readings[:12]


def tokens(image):
    text = tesseract(cv2.cvtColor(shrink(image, 1600), cv2.COLOR_BGR2GRAY), '--psm', '11')
    return list(dict.fromkeys(re.findall(r'[A-Z0-9]{6,14}', re.sub(r'(?<=[0-9])[ .\-](?=[0-9A-Z])', '', text))))[:200]


def sharpness(image):
    return round(float(cv2.Laplacian(cv2.cvtColor(shrink(image, 1000), cv2.COLOR_BGR2GRAY), cv2.CV_64F).var()), 1)


def analyze(job):
    front = decode(job['front'])
    back = decode(job['back']) if job.get('back') else None
    small, found = faces(front)
    portrait = feature(small, found[0]) if found else None
    result = {'document': {'faces': len(found), 'sharpness': sharpness(front), 'mrz': mrz(back if back is not None else front), 'tokens': tokens(front)}}
    if job.get('selfie'):
        result['selfie'], selfie = person(decode(job['selfie']))
        result['documentSelfie'] = similarity(portrait, selfie)
        if job.get('challenge'):
            result['challenge'], challenge = person(decode(job['challenge']))
            result['selfieChallenge'] = similarity(selfie, challenge)
    return result


def check(job):
    """Loads what a job needs, so a broken image fails at start and not on somebody's document."""
    global _recognizer
    faces(np.zeros((320, 320, 3), np.uint8))
    _recognizer = cv2.FaceRecognizerSF.create(f'{MODELS}/sface.onnx', '')
    subprocess.run(['tesseract', '--version'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    return {}


def main():
    unreadable()
    job = json.load(sys.stdin)
    try:
        answer = {'ok': True, **{'sanitize': sanitize, 'analyze': analyze, 'check': check}[job['op']](job)}
    except Refused as refused:
        answer = {'ok': False, 'code': str(refused)}
    except Exception:  # never let a parser message, which may quote content, out of the process
        # What reaches analyze was drawn by sanitize: failing there is the engine's fault, never the person's.
        answer = {'ok': False, 'code': 'IMAGE_UNREADABLE' if job['op'] == 'sanitize' else 'ENGINE_ERROR'}
    json.dump(answer, sys.stdout)


if __name__ == '__main__':
    main()
