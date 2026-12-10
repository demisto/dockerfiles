# Last modified: 2026-12-08T12:37:58.686887+00:00

FROM demisto/btfl-soup:4.15.0.15601895

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
