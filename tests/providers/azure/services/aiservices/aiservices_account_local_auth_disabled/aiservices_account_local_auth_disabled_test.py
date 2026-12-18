from unittest import mock

from prowler.providers.azure.services.aiservices.aiservices_service import Account
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    generic_arm_client,
    patch_generic_arm_client,
)

CHECK = "prowler.providers.azure.services.aiservices.aiservices_account_local_auth_disabled.aiservices_account_local_auth_disabled"
ACCOUNT_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg-test/providers/Microsoft.CognitiveServices/accounts/openai-prod"


def execute(accounts: dict) -> list:
    aiservices_client = mock.MagicMock()
    aiservices_client.accounts = accounts
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        # Importing the check builds its service client once. A fake ARM
        # client keeps that import from reaching Azure.
        patch_generic_arm_client(generic_arm_client({})),
        mock.patch(f"{CHECK}.aiservices_client", new=aiservices_client),
    ):
        from prowler.providers.azure.services.aiservices.aiservices_account_local_auth_disabled.aiservices_account_local_auth_disabled import (
            aiservices_account_local_auth_disabled,
        )

        return aiservices_account_local_auth_disabled().execute()


def account(**posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            ACCOUNT_ID: Account(
                id=ACCOUNT_ID,
                name="openai-prod",
                location="westeurope",
                kind="OpenAI",
                endpoint="https://openai-prod.openai.azure.com/",
                **posture,
            )
        }
    }


class Test_aiservices_account_local_auth_disabled:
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
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} has local (API key) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "openai-prod"
        assert result[0].resource_id == ACCOUNT_ID
        assert result[0].location == "westeurope"

    def test_local_auth_enabled(self):
        result = execute(account(disable_local_auth=False))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} allows local (API key) authentication: disableLocalAuth is false."
        )
        assert result[0].resource_id == ACCOUNT_ID

    def test_local_auth_not_set(self):
        # The property did not come back from ARM: never a PASS.
        result = execute(account())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} allows local (API key) authentication: disableLocalAuth is not set."
        )
