from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.generic_resource import (
    AzureGenericResourceService,
    optional_bool,
    optional_str,
)

# Microsoft.CognitiveServices/accounts, read at api-version 2024-10-01.
# Property paths, from the ARM reference
# (https://learn.microsoft.com/en-us/azure/templates/microsoft.cognitiveservices/2024-10-01/accounts
# and https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/accounts/get?view=rest-aiservices-accountmanagement-2024-10-01):
#   kind                                  account kind (OpenAI, AIServices, ...)
#   properties.publicNetworkAccess        'Enabled' | 'Disabled'
#   properties.networkAcls.defaultAction  'Allow' | 'Deny'
#   properties.disableLocalAuth           bool
#   properties.endpoint                   account endpoint (read-only)
#   properties.endpoints                  named endpoints (read-only)
# The listing does not return properties, so each account is fetched by ID.
RESOURCE_TYPE = "Microsoft.CognitiveServices/accounts"
API_VERSION = "2024-10-01"


class AIServices(AzureGenericResourceService):
    """Azure AI services (Microsoft.CognitiveServices/accounts).

    Covers every account kind, including Azure OpenAI (`OpenAI`) and
    Azure AI Foundry (`AIServices`).

    Upstream Prowler reads the same accounts with azure-mgmt-cognitiveservices.
    That package is not a dependency here, so this service keeps upstream's
    name and check IDs and reads through the generic ARM client instead.
    """

    def __init__(self, provider: AzureProvider):
        super().__init__(provider)
        self.accounts = self._get_accounts()

    def _get_accounts(self) -> dict[str, dict[str, "Account"]]:
        """Get the AI services accounts of every audited subscription.

        Returns:
            Accounts keyed by subscription name, then by account resource ID.
        """
        logger.info("AIServices - Getting accounts...")
        return self._get_resources(RESOURCE_TYPE, API_VERSION, self._to_account)

    @staticmethod
    def _to_account(_subscription: str, _client, resource) -> "Account":
        """Map an ARM account to the Prowler model, keeping unset properties as None."""
        properties = resource.properties
        network_acls = properties.get("networkAcls")
        endpoints = properties.get("endpoints")
        return Account(
            id=resource.id,
            name=resource.name,
            location=resource.location or "global",
            kind=resource.kind or "",
            endpoint=optional_str(properties.get("endpoint")),
            endpoints=endpoints if isinstance(endpoints, dict) else {},
            public_network_access=optional_str(properties.get("publicNetworkAccess")),
            network_acls_default_action=optional_str(
                network_acls.get("defaultAction")
                if isinstance(network_acls, dict)
                else None
            ),
            disable_local_auth=optional_bool(properties.get("disableLocalAuth")),
        )


class Account(BaseModel):
    """Azure AI services account.

    The three posture fields are None when ARM returned the account without
    the property.
    """

    id: str
    name: str
    location: str
    kind: str = ""
    endpoint: Optional[str] = None
    endpoints: dict = {}
    public_network_access: Optional[str] = None
    network_acls_default_action: Optional[str] = None
    disable_local_auth: Optional[bool] = None
