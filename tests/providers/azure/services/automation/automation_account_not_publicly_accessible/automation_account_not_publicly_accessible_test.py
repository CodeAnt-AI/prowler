from unittest import mock

from prowler.providers.azure.services.automation.automation_service import (
    AutomationAccount,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    generic_arm_client,
    patch_generic_arm_client,
)

CHECK = "prowler.providers.azure.services.automation.automation_account_not_publicly_accessible.automation_account_not_publicly_accessible"
ACCOUNT_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg-test/providers/Microsoft.Automation/automationAccounts/runbooks-prod"


def execute(accounts: dict) -> list:
    automation_client = mock.MagicMock()
    automation_client.accounts = accounts
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        # Importing the check builds its service client once. A fake ARM
        # client keeps that import from reaching Azure.
        patch_generic_arm_client(generic_arm_client({})),
        mock.patch(f"{CHECK}.automation_client", new=automation_client),
    ):
        from prowler.providers.azure.services.automation.automation_account_not_publicly_accessible.automation_account_not_publicly_accessible import (
            automation_account_not_publicly_accessible,
        )

        return automation_account_not_publicly_accessible().execute()


def account(**posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            ACCOUNT_ID: AutomationAccount(
                id=ACCOUNT_ID, name="runbooks-prod", location="westeurope", **posture
            )
        }
    }


class Test_automation_account_not_publicly_accessible:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_accounts(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_public_network_access_disabled(self):
        result = execute(account(public_network_access=False))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Automation account runbooks-prod from subscription {AZURE_SUBSCRIPTION_ID} is not reachable from the public internet: publicNetworkAccess is false."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "runbooks-prod"
        assert result[0].resource_id == ACCOUNT_ID
        assert result[0].location == "westeurope"

    def test_public_network_access_enabled(self):
        result = execute(account(public_network_access=True))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Automation account runbooks-prod from subscription {AZURE_SUBSCRIPTION_ID} accepts traffic from any internet address on its webhook and agent endpoints: publicNetworkAccess is true."
        )
        assert result[0].resource_id == ACCOUNT_ID

    def test_public_network_access_not_set(self):
        # The property did not come back from ARM: never a PASS.
        result = execute(account())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Automation account runbooks-prod from subscription {AZURE_SUBSCRIPTION_ID} accepts traffic from any internet address on its webhook and agent endpoints: publicNetworkAccess is not set."
        )
