from prowler.providers.azure.services.eventhub.eventhub_service import EventHub
from prowler.providers.common.provider import Provider

eventhub_client = EventHub(Provider.get_global_provider())
