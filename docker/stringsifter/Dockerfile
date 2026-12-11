# Last modified: 2026-12-09T16:42:27.481089+00:00
FROM demisto/python3-deb:3.12.16.15586092
# because of this issue we still using 3.11 https://github.com/mandiant/stringsifter/issues/41

COPY requirements.txt .
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends python3-dev  \
    make gcc g++ wget git libgomp1 \
    && pip install --no-cache-dir -r requirements.txt \
    && apt-get purge -y --auto-remove gcc g++ make python3-dev wget git
