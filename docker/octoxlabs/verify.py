import inspect

from octoxlabs import OctoxLabs

# The OctoxLabs integration builds the client as
# OctoxLabs(ip=..., token=..., https_proxy=..., no_verify=...), the 0.x API.
# The constructor connects to the server, so check its signature instead.
params = inspect.signature(OctoxLabs).parameters
for name in ("ip", "token", "https_proxy", "no_verify"):
    assert name in params, f"OctoxLabs() has no '{name}' parameter; the integration needs the 0.x SDK"

print("octoxlabs SDK matches the 0.x API used by the integration")
