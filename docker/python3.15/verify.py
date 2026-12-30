import ssl
import sys

assert sys.version_info[:2] == (3, 15), f"Expected Python 3.15, got {sys.version}"
assert sys.version_info.releaselevel == "final", f"Expected a stable release, got {sys.version}"
print(f"Python {sys.version} with {ssl.OPENSSL_VERSION} is good")
