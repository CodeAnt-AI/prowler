from prowler.providers.azure.services.servicebus.servicebus_service import ServiceBus
from prowler.providers.common.provider import Provider

servicebus_client = ServiceBus(Provider.get_global_provider())
