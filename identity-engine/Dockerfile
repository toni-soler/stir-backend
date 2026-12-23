# syntax=docker/dockerfile:1.7
# The only place in STIR where a picture of a document or a face is decoded. No network beyond STIR
# itself, no database, no secret but its own token, no writable disk (see deploy/compose.identity.yml).
FROM python:3.12-slim-bookworm AS base
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt
# The directory first: created by ADD it would take the files' mode and be closed to the unprivileged user.
RUN mkdir models
# OpenCV Zoo models: YuNet (MIT) detects faces, SFace (Apache-2.0) compares them. Pinned by revision and digest.
ADD --checksum=sha256:8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4 --chmod=0444 \
  https://media.githubusercontent.com/media/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_detection_yunet/face_detection_yunet_2023mar.onnx models/yunet.onnx
ADD --checksum=sha256:0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79 --chmod=0444 \
  https://media.githubusercontent.com/media/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_recognition_sface/face_recognition_sface_2021dec.onnx models/sface.onnx
COPY server.py worker.py ./

# `docker build --target test`: the engine against synthetic specimens and public-domain portraits.
FROM base AS test
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core fonts-ocr-b && rm -rf /var/lib/apt/lists/* \
  && pip install --no-cache-dir pillow==11.1.0
# Public-domain NASA portraits (Wikimedia Commons), digest-checked, only in this test image: a1 and a2 are the same person.
RUN mkdir faces && python - <<'PY'
import hashlib, urllib.request
base = 'https://upload.wikimedia.org/wikipedia/commons/'
for name, path, digest in (
        ('a1', 'f/f2/Eileen_Collins%2C_early_NASA_portrait.jpg', '788e97c3a72c1a3e06a21a24841a6e4b71b38df7b37c0699658b091043b45207'),
        ('a2', '8/88/Commander_Eileen_Collins_-_GPN-2000-001177.jpg', '752846bd7bc6496b66ee4aebf1799635b676ba15b2c06adb6cf7be6da1eb91bb'),
        ('b', '0/04/Mae_Jemison_-_Official_portrait_of_1987_astronaut_candidate.jpg', 'c700b2b542123c5599c920b93a1e9bc1c0b75715fa989a0b615cdbfd16fc5318')):
    request = urllib.request.Request(base + path, headers={'User-Agent': 'stir-identity-tests/1.0'})
    data = urllib.request.urlopen(request, timeout=60).read()
    assert hashlib.sha256(data).hexdigest() == digest, name
    open(f'faces/{name}.jpg', 'wb').write(data)
PY
COPY specimen.py test_engine.py ./
# As the user it really runs as.
USER 10001
CMD ["python", "test_engine.py"]

FROM base
USER 10001
EXPOSE 8097
HEALTHCHECK --interval=10s --timeout=5s --retries=12 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8097/health', timeout=4)"]
ENTRYPOINT ["python", "server.py"]
