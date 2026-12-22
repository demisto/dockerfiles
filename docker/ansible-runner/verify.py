import ansible_runner
import ssh_agent_setup
from azure.storage.blob import BlobServiceClient

# All azure.azcollection modules fail when any of the Azure SDK imports in azure_rm_common fail.
from ansible_collections.azure.azcollection.plugins.module_utils import azure_rm_common

assert azure_rm_common.HAS_AZURE, f"azure.azcollection is missing required Azure libraries:\n{azure_rm_common.HAS_AZURE_EXC}"

print('All good')
