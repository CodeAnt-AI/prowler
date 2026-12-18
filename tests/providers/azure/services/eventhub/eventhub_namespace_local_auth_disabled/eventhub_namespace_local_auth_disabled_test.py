from unittest import mock

from prowler.providers.azure.services.eventhub.eventhub_service import (
    Namespace,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    generic_arm_client,
    patch_generic_arm_client,
)

CHECK = "prowler.providers.azure.services.eventhub.eventhub_namespace_local_auth_disabled.eventhub_namespace_local_auth_disabled"
NAMESPACE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg-test/providers/Microsoft.EventHub/namespaces/telemetry-prod"
PREFIX = (
    f"Event Hubs namespace telemetry-prod from subscription {AZURE_SUBSCRIPTION_ID}"
)


def execute(namespaces: dict) -> list:
    eventhub_client = mock.MagicMock()
    eventhub_client.namespaces = namespaces
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        # Importing the check builds its service client once. A fake ARM
        # client keeps that import from reaching Azure.
        patch_generic_arm_client(generic_arm_client({})),
        mock.patch(f"{CHECK}.eventhub_client", new=eventhub_client),
    ):
        from prowler.providers.azure.services.eventhub.eventhub_namespace_local_auth_disabled.eventhub_namespace_local_auth_disabled import (
            eventhub_namespace_local_auth_disabled,
        )

        return eventhub_namespace_local_auth_disabled().execute()


def namespace(**posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            NAMESPACE_ID: Namespace(
                id=NAMESPACE_ID,
                name="telemetry-prod",
                location="westeurope",
                sku="Premium",
                endpoint="https://telemetry-prod.servicebus.windows.net:443/",
                **posture,
            )
        }
    }


class Test_eventhub_namespace_local_auth_disabled:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_namespaces(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_local_auth_disabled(self):
        result = execute(namespace(disable_local_auth=True))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} has local (SAS key) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "telemetry-prod"
        assert result[0].resource_id == NAMESPACE_ID
        assert result[0].location == "westeurope"

    def test_local_auth_enabled(self):
        result = execute(namespace(disable_local_auth=False))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts local (SAS key) authentication: disableLocalAuth is false."
        )
        assert result[0].resource_id == NAMESPACE_ID

    def test_local_auth_not_set(self):
        # The property did not come back from ARM: never a PASS.
        result = execute(namespace())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts local (SAS key) authentication: disableLocalAuth is not set."
        )
