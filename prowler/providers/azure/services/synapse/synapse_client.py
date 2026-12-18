from prowler.providers.azure.services.synapse.synapse_service import Synapse
from prowler.providers.common.provider import Provider

synapse_client = Synapse(Provider.get_global_provider())
