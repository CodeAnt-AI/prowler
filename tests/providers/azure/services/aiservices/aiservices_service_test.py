from unittest import mock

from azure.core.exceptions import HttpResponseError

from prowler.providers.azure.services.aiservices.aiservices_service import (
    API_VERSION,
    RESOURCE_TYPE,
    Account,
    AIServices,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    LOCATION,
    arm_id,
    arm_resource,
    generic_arm_client,
    patch_generic_arm_client,
)

ACCOUNT_ID = arm_id(RESOURCE_TYPE, "openai-prod")


def build_service(client):
    with patch_generic_arm_client(client):
        return AIServices(set_mocked_azure_provider())


class Test_AIServices_Service:
    def test_get_client(self):
        aiservices = build_service(generic_arm_client({}))
        assert list(aiservices.clients) == [AZURE_SUBSCRIPTION_ID]

    def test_get_client_class(self):
        # The real client class, built without letting it list anything.
        with mock.patch.object(AIServices, "_get_resources", return_value={}):
            aiservices = AIServices(set_mocked_azure_provider())
        assert (
            aiservices.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_get_accounts_no_accounts(self):
        aiservices = build_service(generic_arm_client({}))
        assert aiservices.accounts == {AZURE_SUBSCRIPTION_ID: {}}

    def test_get_accounts(self):
        client = generic_arm_client(
            {
                ACCOUNT_ID: arm_resource(
                    RESOURCE_TYPE,
                    "openai-prod",
                    {
                        "publicNetworkAccess": "Enabled",
                        "networkAcls": {"defaultAction": "Deny", "ipRules": []},
                        "disableLocalAuth": True,
                        "endpoint": "https://openai-prod.openai.azure.com/",
                        "endpoints": {
                            "OpenAI Language Model Instance API": "https://openai-prod.openai.azure.com/"
                        },
                    },
                    kind="OpenAI",
                )
            }
        )

        aiservices = build_service(client)

        client.resources.list.assert_called_once_with(
            filter="resourceType eq 'Microsoft.CognitiveServices/accounts'"
        )
        client.resources.get_by_id.assert_called_once_with(ACCOUNT_ID, API_VERSION)
        assert aiservices.accounts == {
            AZURE_SUBSCRIPTION_ID: {
                ACCOUNT_ID: Account(
                    id=ACCOUNT_ID,
                    name="openai-prod",
                    location=LOCATION,
                    kind="OpenAI",
                    endpoint="https://openai-prod.openai.azure.com/",
                    endpoints={
                        "OpenAI Language Model Instance API": "https://openai-prod.openai.azure.com/"
                    },
                    public_network_access="Enabled",
                    network_acls_default_action="Deny",
                    disable_local_auth=True,
                )
            }
        }

    def test_get_accounts_keeps_unset_properties_as_none(self):
        client = generic_arm_client(
            {
                ACCOUNT_ID: arm_resource(
                    RESOURCE_TYPE,
                    "openai-prod",
                    {"provisioningState": "Succeeded"},
                    kind="AIServices",
                )
            }
        )

        account = build_service(client).accounts[AZURE_SUBSCRIPTION_ID][ACCOUNT_ID]

        assert account.kind == "AIServices"
        assert account.public_network_access is None
        assert account.network_acls_default_action is None
        assert account.disable_local_auth is None
        assert account.endpoint is None
        assert account.endpoints == {}

    def test_get_accounts_leaves_out_an_account_that_cannot_be_read(self):
        other_id = arm_id(RESOURCE_TYPE, "speech-dev")
        client = generic_arm_client(
            {
                ACCOUNT_ID: arm_resource(
                    RESOURCE_TYPE, "openai-prod", {"disableLocalAuth": True}
                ),
                other_id: arm_resource(
                    RESOURCE_TYPE, "speech-dev", {"disableLocalAuth": True}
                ),
            },
            failures={other_id: HttpResponseError("AuthorizationFailed")},
        )

        aiservices = build_service(client)

        assert list(aiservices.accounts[AZURE_SUBSCRIPTION_ID]) == [ACCOUNT_ID]

    def test_get_accounts_listing_fails(self):
        client = generic_arm_client(
            {}, list_error=HttpResponseError("AuthorizationFailed")
        )

        assert build_service(client).accounts == {AZURE_SUBSCRIPTION_ID: {}}
