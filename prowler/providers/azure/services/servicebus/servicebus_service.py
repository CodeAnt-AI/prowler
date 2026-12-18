from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.generic_resource import (
    AzureGenericResourceService,
    optional_bool,
    optional_str,
)

# Microsoft.ServiceBus/namespaces, read at api-version 2024-01-01.
# Property paths, from the ARM reference
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.servicebus/2024-01-01/namespaces
# and https://learn.microsoft.com/en-us/rest/api/servicebus/controlplane/namespaces/get?view=rest-servicebus-controlplane-2024-01-01):
#   sku.name                           'Basic' | 'Standard' | 'Premium'
#   properties.publicNetworkAccess     'Enabled' | 'Disabled' | 'SecuredByPerimeter' (default Enabled)
#   properties.disableLocalAuth        bool; true disables SAS authentication
#   properties.serviceBusEndpoint      namespace endpoint (read-only)
# The listing does not return properties, so each namespace is fetched by ID.
#
# Microsoft.ServiceBus/namespaces/networkRuleSets, name "default", same
# api-version. The namespace does not carry its network rules, so the rule set
# is fetched by ID ({namespace id}/networkRuleSets/default)
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.servicebus/2024-01-01/namespaces/networkrulesets
# and https://learn.microsoft.com/en-us/rest/api/servicebus/controlplane/namespaces/get-network-rule-set?view=rest-servicebus-controlplane-2024-01-01):
#   properties.defaultAction           'Allow' | 'Deny'
#   properties.publicNetworkAccess     'Enabled' | 'Disabled' (default Enabled)
#   properties.ipRules[].ipMask        allowed IP address or CIDR range
#   properties.virtualNetworkRules[]   allowed subnets
RESOURCE_TYPE = "Microsoft.ServiceBus/namespaces"
API_VERSION = "2024-01-01"
NETWORK_RULE_SET_NAME = "default"


class ServiceBus(AzureGenericResourceService):
    """Azure Service Bus (Microsoft.ServiceBus/namespaces)."""

    def __init__(self, provider: AzureProvider):
        super().__init__(provider)
        self.namespaces = self._get_namespaces()

    def _get_namespaces(self) -> dict[str, dict[str, "Namespace"]]:
        """Get the Service Bus namespaces of every audited subscription.

        Returns:
            Namespaces keyed by subscription name, then by namespace resource ID.
        """
        logger.info("ServiceBus - Getting namespaces...")
        return self._get_resources(RESOURCE_TYPE, API_VERSION, self._to_namespace)

    def _to_namespace(self, subscription: str, client, resource) -> "Namespace":
        """Map an ARM namespace to the Prowler model, keeping unset properties as None."""
        properties = resource.properties
        return Namespace(
            id=resource.id,
            name=resource.name,
            location=resource.location or "global",
            sku=optional_str(getattr(resource.sku, "name", None)),
            endpoint=optional_str(properties.get("serviceBusEndpoint")),
            public_network_access=optional_str(properties.get("publicNetworkAccess")),
            disable_local_auth=optional_bool(properties.get("disableLocalAuth")),
            network_rule_set=self._get_network_rule_set(
                subscription, client, resource.id
            ),
        )

    @staticmethod
    def _get_network_rule_set(
        subscription: str, client, namespace_id: str
    ) -> Optional["NetworkRuleSet"]:
        """Get the network rule set of one namespace.

        Returns:
            The rule set, or None when it could not be read. The namespace is
            kept either way: its own properties were read.
        """
        rule_set_id = f"{namespace_id}/networkRuleSets/{NETWORK_RULE_SET_NAME}"
        try:
            properties = client.resources.get_by_id(rule_set_id, API_VERSION).properties
            if not isinstance(properties, dict):
                raise ValueError("ARM returned the network rule set without properties")
            ip_rules = properties.get("ipRules")
            virtual_network_rules = properties.get("virtualNetworkRules")
            return NetworkRuleSet(
                default_action=optional_str(properties.get("defaultAction")),
                public_network_access=optional_str(
                    properties.get("publicNetworkAccess")
                ),
                ip_rules=[
                    rule["ipMask"]
                    for rule in (ip_rules if isinstance(ip_rules, list) else [])
                    if isinstance(rule, dict) and isinstance(rule.get("ipMask"), str)
                ],
                virtual_network_rules=len(
                    virtual_network_rules
                    if isinstance(virtual_network_rules, list)
                    else []
                ),
            )
        except Exception as error:
            logger.error(
                f"Subscription name: {subscription} -- Resource: {rule_set_id} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None


class NetworkRuleSet(BaseModel):
    """Network rule set ("default") of a Service Bus namespace."""

    default_action: Optional[str] = None
    public_network_access: Optional[str] = None
    # ipMask of every IP rule.
    ip_rules: list[str] = []
    # Number of virtual network rules.
    virtual_network_rules: int = 0


class Namespace(BaseModel):
    """Azure Service Bus namespace.

    `public_network_access` and `disable_local_auth` are None when ARM
    returned the namespace without the property. `network_rule_set` is None
    when the rule set could not be read.
    """

    id: str
    name: str
    location: str
    sku: Optional[str] = None
    endpoint: Optional[str] = None
    public_network_access: Optional[str] = None
    disable_local_auth: Optional[bool] = None
    network_rule_set: Optional[NetworkRuleSet] = None
