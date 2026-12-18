from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.generic_resource import (
    AzureGenericResourceService,
    optional_bool,
    optional_str,
)

# Microsoft.EventGrid/topics and Microsoft.EventGrid/domains, both read at
# api-version 2025-02-15. The two types share these property paths, from the
# ARM reference
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.eventgrid/2025-02-15/topics,
# https://learn.microsoft.com/en-us/azure/templates/microsoft.eventgrid/2025-02-15/domains,
# https://learn.microsoft.com/en-us/rest/api/eventgrid/controlplane/topics/get?view=rest-eventgrid-controlplane-2025-02-15
# and https://learn.microsoft.com/en-us/rest/api/eventgrid/controlplane/domains/get?view=rest-eventgrid-controlplane-2025-02-15):
#   properties.publicNetworkAccess     'Enabled' | 'Disabled' (default Enabled)
#   properties.inboundIpRules[].ipMask CIDR range; the rules apply only while
#                                      publicNetworkAccess is Enabled
#   properties.inboundIpRules[].action 'Allow'
#   properties.disableLocalAuth        bool (default false); true leaves only
#                                      Microsoft Entra ID tokens
#   properties.endpoint                publishing endpoint (read-only)
# The listing does not return properties, so each resource is fetched by ID.
TOPIC_RESOURCE_TYPE = "Microsoft.EventGrid/topics"
DOMAIN_RESOURCE_TYPE = "Microsoft.EventGrid/domains"
API_VERSION = "2025-02-15"


class EventGrid(AzureGenericResourceService):
    """Azure Event Grid custom topics and domains."""

    def __init__(self, provider: AzureProvider):
        super().__init__(provider)
        self.topics = self._get_topics()
        self.domains = self._get_domains()

    def _get_topics(self) -> dict[str, dict[str, "Topic"]]:
        """Get the Event Grid topics of every audited subscription.

        Returns:
            Topics keyed by subscription name, then by topic resource ID.
        """
        logger.info("EventGrid - Getting topics...")
        return self._get_resources(
            TOPIC_RESOURCE_TYPE,
            API_VERSION,
            lambda _subscription, _client, resource: Topic(**self._fields(resource)),
        )

    def _get_domains(self) -> dict[str, dict[str, "Domain"]]:
        """Get the Event Grid domains of every audited subscription.

        Returns:
            Domains keyed by subscription name, then by domain resource ID.
        """
        logger.info("EventGrid - Getting domains...")
        return self._get_resources(
            DOMAIN_RESOURCE_TYPE,
            API_VERSION,
            lambda _subscription, _client, resource: Domain(**self._fields(resource)),
        )

    @staticmethod
    def _fields(resource) -> dict:
        """Map an ARM topic or domain to model fields, keeping unset properties as None."""
        properties = resource.properties
        inbound_ip_rules = properties.get("inboundIpRules")
        return {
            "id": resource.id,
            "name": resource.name,
            "location": resource.location or "global",
            "endpoint": optional_str(properties.get("endpoint")),
            "public_network_access": optional_str(
                properties.get("publicNetworkAccess")
            ),
            "inbound_ip_rules": [
                rule["ipMask"]
                for rule in (
                    inbound_ip_rules if isinstance(inbound_ip_rules, list) else []
                )
                if isinstance(rule, dict)
                and isinstance(rule.get("ipMask"), str)
                and str(rule.get("action", "Allow")).lower() == "allow"
            ],
            "disable_local_auth": optional_bool(properties.get("disableLocalAuth")),
        }


class Topic(BaseModel):
    """Azure Event Grid custom topic.

    `public_network_access` and `disable_local_auth` are None when ARM
    returned the resource without the property.
    """

    id: str
    name: str
    location: str
    endpoint: Optional[str] = None
    public_network_access: Optional[str] = None
    # ipMask of every inbound IP rule that allows traffic.
    inbound_ip_rules: list[str] = []
    disable_local_auth: Optional[bool] = None


class Domain(Topic):
    """Azure Event Grid domain. Same posture properties as a topic."""
