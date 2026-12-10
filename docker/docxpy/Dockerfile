# Last modified: 2026-12-08T05:55:48.389351+00:00

FROM demisto/python3:3.12.16.15587674

COPY requirements.txt .

# The lxml wheel statically links its own libxml2/libxslt, so the system
# copies are not needed at runtime and only add an outdated parser to the image.
RUN pip install --no-cache-dir -r requirements.txt
