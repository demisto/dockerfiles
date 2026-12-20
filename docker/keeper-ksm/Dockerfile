# Last modified: 2026-12-20T17:06:47.965402+00:00

FROM demisto/crypto:1.0.0.16085467

COPY requirements.txt .

# verify_licenses.py needs the latest pip
RUN pip3 install --no-cache-dir --upgrade pip

RUN apk add --no-cache busybox=1.38.0-r13

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
