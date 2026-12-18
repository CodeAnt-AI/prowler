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

CHECK = "prowler.providers.azure.services.automation.automation_account_local_auth_disabled.automation_account_local_auth_disabled"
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
        from prowler.providers.azure.services.automation.automation_account_local_auth_disabled.automation_account_local_auth_disabled import (
            automation_account_local_auth_disabled,
        )

        return automation_account_local_auth_disabled().execute()


def account(**posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            ACCOUNT_ID: AutomationAccount(
                id=ACCOUNT_ID, name="runbooks-prod", location="westeurope", **posture
            )
        }
    }


class Test_automation_account_local_auth_disabled:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_accounts(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_local_auth_disabled(self):
        result = execute(account(disable_local_auth=True))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Automation account runbooks-prod from subscription {AZURE_SUBSCRIPTION_ID} has local (key-based) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "runbooks-prod"
        assert result[0].resource_id == ACCOUNT_ID
        assert result[0].location == "westeurope"

    def test_local_auth_enabled(self):
        result = execute(account(disable_local_auth=False))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Automation account runbooks-prod from subscription {AZURE_SUBSCRIPTION_ID} accepts local (key-based) authentication: disableLocalAuth is false."
        )
        assert result[0].resource_id == ACCOUNT_ID

    def test_local_auth_not_set(self):
        # The property did not come back from ARM: never a PASS.
        result = execute(account())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Automation account runbooks-prod from subscription {AZURE_SUBSCRIPTION_ID} accepts local (key-based) authentication: disableLocalAuth is not set."
        )
