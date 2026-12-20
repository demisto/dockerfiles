# Last modified: 2026-12-20T17:09:32.870288+00:00

FROM demisto/crypto:1.0.0.16085467

COPY requirements.txt .

RUN apk upgrade --no-cache busybox \
  && apk --update add --no-cache --virtual .build-dependencies python3-dev build-base wget git \
  && pip install --no-cache-dir -r requirements.txt \
  && pip install --no-cache-dir "pyopenssl>=26.0.0" "cryptography>=48.0.1" "urllib3>=2.6.3" \
  && apk del .build-dependencies
