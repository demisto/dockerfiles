# Last modified: 2026-12-22T05:58:42.062814+00:00

FROM demisto/python3:3.12.16.16131418

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  libffi-dev openssl-dev \
  && pip install --no-cache-dir -r requirements.txt \
  && apk del .build-dependencies
