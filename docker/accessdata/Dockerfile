# Last modified: 2026-12-21T16:40:35.807535+00:00

FROM demisto/python3:3.12.16.16131418

COPY requirements.txt .

RUN apk --update add --no-cache --virtual .build-dependencies \
  python3-dev \
  build-base \
  git \
&& pip install --no-cache-dir -r requirements.txt \
&& apk del .build-dependencies
