from unittest import mock

from azure.core.exceptions import HttpResponseError

from prowler.providers.azure.services.automation.automation_service import (
    API_VERSION,
    RESOURCE_TYPE,
    Automation,
    AutomationAccount,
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

ACCOUNT_ID = arm_id(RESOURCE_TYPE, "runbooks-prod")
HYBRID_URL = "https://11111111-1111-1111-1111-111111111111.jrds.we.azure-automation.net/automationAccounts/11111111-1111-1111-1111-111111111111"


def build_service(client):
    with patch_generic_arm_client(client):
        return Automation(set_mocked_azure_provider())


class Test_Automation_Service:
    def test_get_client(self):
        automation = build_service(generic_arm_client({}))
        assert list(automation.clients) == [AZURE_SUBSCRIPTION_ID]

    def test_get_client_class(self):
        # The real client class, built without letting it list anything.
        with mock.patch.object(Automation, "_get_resources", return_value={}):
            automation = Automation(set_mocked_azure_provider())
        assert (
            automation.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_get_accounts_no_accounts(self):
        automation = build_service(generic_arm_client({}))
        assert automation.accounts == {AZURE_SUBSCRIPTION_ID: {}}

    def test_get_accounts(self):
        client = generic_arm_client(
            {
                ACCOUNT_ID: arm_resource(
                    RESOURCE_TYPE,
                    "runbooks-prod",
                    {
                        "publicNetworkAccess": False,
                        "disableLocalAuth": True,
                        "automationHybridServiceUrl": HYBRID_URL,
                        "state": "Ok",
                    },
                )
            }
        )

        automation = build_service(client)

        client.resources.list.assert_called_once_with(
            filter="resourceType eq 'Microsoft.Automation/automationAccounts'"
        )
        client.resources.get_by_id.assert_called_once_with(ACCOUNT_ID, API_VERSION)
        assert automation.accounts == {
            AZURE_SUBSCRIPTION_ID: {
                ACCOUNT_ID: AutomationAccount(
                    id=ACCOUNT_ID,
                    name="runbooks-prod",
                    location=LOCATION,
                    endpoint=HYBRID_URL,
                    public_network_access=False,
                    disable_local_auth=True,
                )
            }
        }

    def test_get_accounts_keeps_unset_properties_as_none(self):
        client = generic_arm_client(
            {ACCOUNT_ID: arm_resource(RESOURCE_TYPE, "runbooks-prod", {"state": "Ok"})}
        )

        account = build_service(client).accounts[AZURE_SUBSCRIPTION_ID][ACCOUNT_ID]

        assert account.public_network_access is None
        assert account.disable_local_auth is None
        assert account.endpoint is None

    def test_get_accounts_leaves_out_an_account_that_cannot_be_read(self):
        other_id = arm_id(RESOURCE_TYPE, "runbooks-dev")
        client = generic_arm_client(
            {
                ACCOUNT_ID: arm_resource(
                    RESOURCE_TYPE, "runbooks-prod", {"state": "Ok"}
                ),
                other_id: arm_resource(RESOURCE_TYPE, "runbooks-dev", {"state": "Ok"}),
            },
            failures={other_id: HttpResponseError("AuthorizationFailed")},
        )

        automation = build_service(client)

        assert list(automation.accounts[AZURE_SUBSCRIPTION_ID]) == [ACCOUNT_ID]

    def test_get_accounts_listing_fails(self):
        client = generic_arm_client(
            {}, list_error=HttpResponseError("AuthorizationFailed")
        )

        assert build_service(client).accounts == {AZURE_SUBSCRIPTION_ID: {}}
