# Libraries GitHubApiModule needs (GitHub, GitHub IAM, Github Feed, GitHub MCP, GitHub Event Collector)
import dateparser  # noqa: F401
import jwt
import mcp  # noqa: F401
import plyara  # noqa: F401
import tldextract  # noqa: F401
from stix2patterns.pattern import Pattern  # noqa: F401
from taxii2client import v20, v21  # noqa: F401

jwt.encode({"iss": "test"}, "secret", algorithm="HS256")
print("GitHub libraries loaded correctly!")
