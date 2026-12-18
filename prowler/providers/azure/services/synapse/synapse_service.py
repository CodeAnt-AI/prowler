from ipaddress import IPv4Address
from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.generic_resource import (
    AzureGenericResourceService,
    optional_str,
)

# Microsoft.Synapse/workspaces, read at api-version 2021-06-01.
# Property paths, from the ARM reference
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.synapse/2021-06-01/workspaces
# and https://learn.microsoft.com/en-us/rest/api/synapse/resourcemanager/workspaces/get?view=rest-synapse-resourcemanager-2021-06-01):
#   properties.publicNetworkAccess     'Enabled' | 'Disabled' (default Enabled)
#   properties.connectivityEndpoints   object, endpoint name -> address (read-only)
# The listing does not return properties, so each workspace is fetched by ID.
#
# Microsoft.Synapse/workspaces/firewallRules, same api-version. The workspace
# does not carry its IP firewall rules, so they are listed under its ID
# ({workspace id}/firewallRules)
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.synapse/2021-06-01/workspaces/firewallrules
# and https://learn.microsoft.com/en-us/rest/api/synapse/resourcemanager/ip-firewall-rules/list-by-workspace?view=rest-synapse-resourcemanager-2021-06-01):
#   value[].name
#   value[].properties.startIpAddress  IPv4
#   value[].properties.endIpAddress    IPv4
#   nextLink                           set when the listing has more pages
RESOURCE_TYPE = "Microsoft.Synapse/workspaces"
API_VERSION = "2021-06-01"


class Synapse(AzureGenericResourceService):
    """Azure Synapse Analytics (Microsoft.Synapse/workspaces)."""

    def __init__(self, provider: AzureProvider):
        super().__init__(provider)
        self.workspaces = self._get_workspaces()

    def _get_workspaces(self) -> dict[str, dict[str, "Workspace"]]:
        """Get the Synapse workspaces of every audited subscription.

        Returns:
            Workspaces keyed by subscription name, then by workspace resource ID.
        """
        logger.info("Synapse - Getting workspaces...")
        return self._get_resources(RESOURCE_TYPE, API_VERSION, self._to_workspace)

    def _to_workspace(self, subscription: str, client, resource) -> "Workspace":
        """Map an ARM workspace to the Prowler model, keeping unset properties as None."""
        properties = resource.properties
        connectivity_endpoints = properties.get("connectivityEndpoints")
        firewall_rules = self._get_firewall_rules(subscription, client, resource.id)
        return Workspace(
            id=resource.id,
            name=resource.name,
            location=resource.location or "global",
            connectivity_endpoints=(
                connectivity_endpoints
                if isinstance(connectivity_endpoints, dict)
                else {}
            ),
            public_network_access=optional_str(properties.get("publicNetworkAccess")),
            firewall_rules=firewall_rules or [],
            firewall_rules_read=firewall_rules is not None,
        )

    def _get_firewall_rules(
        self, subscription: str, client, workspace_id: str
    ) -> Optional[list["FirewallRule"]]:
        """List the IP firewall rules of one workspace.

        Returns:
            Every rule, or None when the full list could not be read: the call
            failed, the listing has more pages, or a rule is not two IPv4
            addresses. The workspace is kept either way.
        """
        rules_id = f"{workspace_id}/firewallRules"
        try:
            listing = self._get_json(client, rules_id, API_VERSION)
            if not isinstance(listing, dict) or not isinstance(
                listing.get("value"), list
            ):
                raise ValueError("ARM returned an unexpected firewall rule listing")
            if listing.get("nextLink"):
                raise ValueError("the firewall rule listing has more pages")
            rules = []
            for item in listing["value"]:
                rule = FirewallRule(
                    name=item["name"],
                    start_ip_address=item["properties"]["startIpAddress"],
                    end_ip_address=item["properties"]["endIpAddress"],
                )
                # Raises ValueError unless both ends are IPv4 addresses.
                IPv4Address(rule.start_ip_address)
                IPv4Address(rule.end_ip_address)
                rules.append(rule)
            return rules
        except Exception as error:
            logger.error(
                f"Subscription name: {subscription} -- Resource: {rules_id} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None


class FirewallRule(BaseModel):
    """IP firewall rule of a Synapse workspace: an allowed IPv4 range."""

    name: str
    start_ip_address: str
    end_ip_address: str


class Workspace(BaseModel):
    """Azure Synapse workspace.

    `public_network_access` is None when ARM returned the workspace without
    the property. `firewall_rules` is the complete rule list only when
    `firewall_rules_read` is True.
    """

    id: str
    name: str
    location: str
    connectivity_endpoints: dict = {}
    public_network_access: Optional[str] = None
    firewall_rules: list[FirewallRule] = []
    firewall_rules_read: bool = False
