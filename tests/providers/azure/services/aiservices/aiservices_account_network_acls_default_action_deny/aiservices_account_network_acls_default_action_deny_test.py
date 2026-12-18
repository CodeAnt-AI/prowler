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

CHECK = "prowler.providers.azure.services.aiservices.aiservices_account_network_acls_default_action_deny.aiservices_account_network_acls_default_action_deny"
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
        from prowler.providers.azure.services.aiservices.aiservices_account_network_acls_default_action_deny.aiservices_account_network_acls_default_action_deny import (
            aiservices_account_network_acls_default_action_deny,
        )

        return aiservices_account_network_acls_default_action_deny().execute()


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


class Test_aiservices_account_network_acls_default_action_deny:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_accounts(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_public_network_access_disabled(self):
        result = execute(
            account(
                public_network_access="Disabled", network_acls_default_action="Allow"
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} has public network access disabled: publicNetworkAccess is Disabled."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "openai-prod"
        assert result[0].resource_id == ACCOUNT_ID
        assert result[0].location == "westeurope"

    def test_default_action_deny(self):
        result = execute(
            account(public_network_access="Enabled", network_acls_default_action="Deny")
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} restricts public network access to selected networks: publicNetworkAccess is Enabled and networkAcls.defaultAction is Deny."
        )

    def test_default_action_allow(self):
        result = execute(
            account(
                public_network_access="Enabled", network_acls_default_action="Allow"
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} allows public network access from all networks: publicNetworkAccess is Enabled and networkAcls.defaultAction is Allow."
        )
        assert result[0].resource_id == ACCOUNT_ID

    def test_public_network_access_enabled_without_network_acls(self):
        result = execute(account(public_network_access="Enabled"))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} allows public network access from all networks: publicNetworkAccess is Enabled and networkAcls.defaultAction is not set."
        )

    def test_properties_not_set(self):
        # Neither property came back from ARM: never a PASS, and the text
        # says they were not set rather than naming a value nobody read.
        result = execute(account())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"AI services account openai-prod (kind OpenAI) from subscription {AZURE_SUBSCRIPTION_ID} allows public network access from all networks: publicNetworkAccess is not set and networkAcls.defaultAction is not set."
        )
