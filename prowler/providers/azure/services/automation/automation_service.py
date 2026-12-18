from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.generic_resource import (
    AzureGenericResourceService,
    optional_bool,
    optional_str,
)

# Microsoft.Automation/automationAccounts, read at api-version 2023-11-01.
# Property paths, from the ARM reference
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.automation/2023-11-01/automationaccounts
# and https://learn.microsoft.com/en-us/rest/api/automation/automation-account/get?view=rest-automation-2023-11-01):
#   properties.publicNetworkAccess         bool, not the 'Enabled' | 'Disabled'
#                                          string other types use: whether the
#                                          non-ARM endpoints (webhook, agent)
#                                          accept traffic from the internet
#   properties.disableLocalAuth            bool; true blocks requests that do
#                                          not use Microsoft Entra ID
#   properties.automationHybridServiceUrl  account endpoint used to register
#                                          hybrid workers (read-only)
# The listing does not return properties, so each account is fetched by ID.
RESOURCE_TYPE = "Microsoft.Automation/automationAccounts"
API_VERSION = "2023-11-01"


class Automation(AzureGenericResourceService):
    """Azure Automation (Microsoft.Automation/automationAccounts)."""

    def __init__(self, provider: AzureProvider):
        super().__init__(provider)
        self.accounts = self._get_accounts()

    def _get_accounts(self) -> dict[str, dict[str, "AutomationAccount"]]:
        """Get the Automation accounts of every audited subscription.

        Returns:
            Accounts keyed by subscription name, then by account resource ID.
        """
        logger.info("Automation - Getting accounts...")
        return self._get_resources(RESOURCE_TYPE, API_VERSION, self._to_account)

    @staticmethod
    def _to_account(_subscription: str, _client, resource) -> "AutomationAccount":
        """Map an ARM account to the Prowler model, keeping unset properties as None."""
        properties = resource.properties
        return AutomationAccount(
            id=resource.id,
            name=resource.name,
            location=resource.location or "global",
            endpoint=optional_str(properties.get("automationHybridServiceUrl")),
            public_network_access=optional_bool(properties.get("publicNetworkAccess")),
            disable_local_auth=optional_bool(properties.get("disableLocalAuth")),
        )


class AutomationAccount(BaseModel):
    """Azure Automation account.

    `public_network_access` and `disable_local_auth` are None when ARM
    returned the account without the property.
    """

    id: str
    name: str
    location: str
    endpoint: Optional[str] = None
    public_network_access: Optional[bool] = None
    disable_local_auth: Optional[bool] = None
