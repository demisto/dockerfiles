# Last modified: 2026-12-20T16:41:13.180403+00:00

FROM demisto/python3:3.12.16.16085467

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git musl-dev libffi-dev \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
