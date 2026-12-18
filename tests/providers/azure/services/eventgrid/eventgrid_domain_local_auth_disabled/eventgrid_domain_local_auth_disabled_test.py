from unittest import mock

from prowler.providers.azure.services.eventgrid.eventgrid_service import Domain
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    generic_arm_client,
    patch_generic_arm_client,
)

CHECK = "prowler.providers.azure.services.eventgrid.eventgrid_domain_local_auth_disabled.eventgrid_domain_local_auth_disabled"
DOMAIN_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg-test/providers/Microsoft.EventGrid/domains/orders-domain"
PREFIX = f"Event Grid domain orders-domain from subscription {AZURE_SUBSCRIPTION_ID}"


def execute(domains: dict) -> list:
    eventgrid_client = mock.MagicMock()
    eventgrid_client.domains = domains
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        # Importing the check builds its service client once. A fake ARM
        # client keeps that import from reaching Azure.
        patch_generic_arm_client(generic_arm_client({})),
        mock.patch(f"{CHECK}.eventgrid_client", new=eventgrid_client),
    ):
        from prowler.providers.azure.services.eventgrid.eventgrid_domain_local_auth_disabled.eventgrid_domain_local_auth_disabled import (
            eventgrid_domain_local_auth_disabled,
        )

        return eventgrid_domain_local_auth_disabled().execute()


def domain(**posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            DOMAIN_ID: Domain(
                id=DOMAIN_ID,
                name="orders-domain",
                location="westeurope",
                endpoint="https://orders-domain.westeurope-1.eventgrid.azure.net/api/events",
                **posture,
            )
        }
    }


class Test_eventgrid_domain_local_auth_disabled:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_domains(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_local_auth_disabled(self):
        result = execute(domain(disable_local_auth=True))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} has local (access key and SAS) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "orders-domain"
        assert result[0].resource_id == DOMAIN_ID
        assert result[0].location == "westeurope"

    def test_local_auth_enabled(self):
        result = execute(domain(disable_local_auth=False))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts local (access key and SAS) authentication: disableLocalAuth is false."
        )
        assert result[0].resource_id == DOMAIN_ID

    def test_local_auth_not_set(self):
        # The property did not come back from ARM: never a PASS.
        result = execute(domain())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts local (access key and SAS) authentication: disableLocalAuth is not set."
        )
