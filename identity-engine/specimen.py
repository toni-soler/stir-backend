"""Synthetic specimen documents and poses for tests. Never real documents: the names are ICAO's own
specimen ("ERIKSSON", "ANNA MARIA"), the numbers are generated and the pages say SPECIMEN.
"""
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

WEIGHTS = (7, 3, 1)


def check(text):
    value = lambda c: 0 if c == '<' else int(c) if c.isdigit() else ord(c) - 55
    return str(sum(value(c) * WEIGHTS[i % 3] for i, c in enumerate(text)) % 10)


def dni(number):
    return f'{number:08d}' + 'TRWAGMYFPDXBNJZSQVHLCKE'[number % 23]


def td1(country='ESP', number='BAA000589', personal='', birth='800101', expiry='350101'):
    line1 = f'ID{country}{number}{check(number)}{personal}'.ljust(30, '<')
    line2 = f'{birth}{check(birth)}F{expiry}{check(expiry)}{country}'.ljust(29, '<')
    line2 += check(line1[5:30] + line2[0:7] + line2[8:15] + line2[18:29])
    return [line1, line2, 'ERIKSSON<<ANNA<MARIA'.ljust(30, '<')]


def td3(country='UTO', number='L898902C3', birth='740812', expiry='350415', personal=''):
    line1 = f'P<{country}ERIKSSON<<ANNA<MARIA'.ljust(44, '<')
    personal = personal.ljust(14, '<')
    line2 = f'{number}{check(number)}{country}{birth}{check(birth)}F{expiry}{check(expiry)}{personal}{check(personal)}'
    return [line1, line2 + check(line2[0:10] + line2[13:20] + line2[21:43])]


def portrait(face_bgr):
    return Image.fromarray(cv2.cvtColor(face_bgr, cv2.COLOR_BGR2RGB))


OCRB = '/usr/share/fonts/opentype/ocr-b/OCRB.otf'  # the typeface real machine-readable zones use


def page(size, texts=(), face=None, mrz=None, font_path='DejaVuSansMono.ttf'):
    image = Image.new('RGB', size, (226, 234, 240))
    draw = ImageDraw.Draw(image)
    for (x, y), text in texts:
        draw.text((x, y), text, fill=(20, 20, 40), font=ImageFont.truetype(font_path, 34))
    if face is not None:
        photo = portrait(face)
        photo.thumbnail((330, 430))
        image.paste(photo, (50, 130))
    if mrz:
        width, height = size
        advance = ImageFont.truetype(OCRB, 100).getlength(mrz[0]) / 100
        font = ImageFont.truetype(OCRB, int((width - 100) / advance))
        step = int(font.size * 1.45)
        for i, line in enumerate(mrz):
            draw.text((50, height - 40 - step * (len(mrz) - i)), line, fill=(10, 10, 10), font=font)
    return cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)


def id_card(face, personal, **fields):
    lines = td1(personal=personal, **fields)
    front = page((1100, 700), [((420, 40), 'SPECIMEN'), ((420, 160), 'ERIKSSON'), ((420, 220), 'ANNA MARIA'), ((420, 340), personal)], face)
    return front, page((1100, 700), [((420, 40), 'SPECIMEN')], mrz=lines)


def passport(face, **fields):
    lines = td3(**fields)
    number = lines[1][:9].rstrip('<')
    return page((1300, 900), [((420, 40), 'SPECIMEN PASSPORT'), ((420, 160), 'ERIKSSON'), ((420, 220), 'ANNA MARIA'), ((800, 100), number)], face, lines)


def turned(face, towards):
    """The same face as if turned: rotated on a cylinder with the nose standing out. Enough to exercise the pose
    measure with the real models, not a real head turn. `towards` is +1 for the person's own left (image right)."""
    detector = cv2.FaceDetectorYN.create('/app/models/yunet.onnx', '', (face.shape[1], face.shape[0]), 0.8)
    found = detector.detect(face)[1][0]
    eyes = np.linalg.norm(found[6:8] - found[4:6])
    (cx, cy), radius, angle = found[8:10], 1.5 * eyes, np.radians(18)
    ys, xs = np.mgrid[0:face.shape[0], 0:face.shape[1]].astype(np.float32)
    across = np.clip((xs - cx) / radius, -1, 1)
    source = np.where(abs(xs - cx) < radius, cx + radius * np.sin(np.arcsin(across) - towards * angle * (1 - across ** 2)), xs)
    nose = np.exp(-(((xs - cx - towards * radius * np.sin(angle)) / (0.6 * eyes)) ** 2 + ((ys - cy) / (0.9 * eyes)) ** 2))
    return cv2.remap(face, (source - towards * 0.5 * eyes * nose).astype(np.float32), ys, cv2.INTER_LINEAR)


def retake():
    """`python specimen.py --retake`: for each base64 JPEG on a line of stdin, the same scene shot again. Other pixels, as from a
    camera: other bytes around the same pixels would be, and are, recognised as the same picture."""
    import base64
    import sys
    for line in sys.stdin:
        image = cv2.imdecode(np.frombuffer(base64.b64decode(line), np.uint8), cv2.IMREAD_COLOR).astype(np.float32)
        image = np.clip(image + np.random.normal(0, 2, image.shape), 0, 255).astype(np.uint8)
        print(base64.b64encode(cv2.imencode('.jpg', image, [cv2.IMWRITE_JPEG_QUALITY, 92])[1].tobytes()).decode(), flush=True)


def main():
    """Specimens for stir-main/scripts/identity_e2e.py as JSON on stdout: `python specimen.py <dni number>...`."""
    import base64
    import json
    import sys
    if sys.argv[1:] == ['--retake']:
        return retake()
    read = lambda name: cv2.resize(cv2.imread(f'/app/faces/{name}.jpg'), None, fx=0.25, fy=0.25, interpolation=cv2.INTER_AREA)
    first, second, other = read('a1'), read('a2'), read('b')
    encode = lambda image: base64.b64encode(cv2.imencode('.jpg', image, [cv2.IMWRITE_JPEG_QUALITY, 92])[1].tobytes()).decode()
    out = {'holder': {'selfie': second, 'left': turned(second, 1), 'right': turned(second, -1)}, 'other': {'selfie': other, 'left': turned(other, 1), 'right': turned(other, -1)}}
    for n, number in enumerate(sys.argv[1:]):
        for name, expiry in (('card', '350101'), ('expired', '200101')):
            front, back = id_card(first, dni(int(number)), expiry=expiry, number=f'BAA{(int(number) * 7) % 1000000:06d}')
            out[f'{name}{n}'] = {'front': front, 'back': back}
    json.dump({key: {name: encode(image) for name, image in images.items()} for key, images in out.items()}, sys.stdout)


if __name__ == '__main__':
    main()
