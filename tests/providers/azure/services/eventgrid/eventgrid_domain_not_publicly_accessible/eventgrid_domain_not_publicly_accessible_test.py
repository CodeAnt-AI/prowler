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

CHECK = "prowler.providers.azure.services.eventgrid.eventgrid_domain_not_publicly_accessible.eventgrid_domain_not_publicly_accessible"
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
        from prowler.providers.azure.services.eventgrid.eventgrid_domain_not_publicly_accessible.eventgrid_domain_not_publicly_accessible import (
            eventgrid_domain_not_publicly_accessible,
        )

        return eventgrid_domain_not_publicly_accessible().execute()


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


class Test_eventgrid_domain_not_publicly_accessible:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_domains(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_public_network_access_disabled(self):
        result = execute(domain(public_network_access="Disabled"))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} is not reachable from the public internet: publicNetworkAccess is Disabled."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "orders-domain"
        assert result[0].resource_id == DOMAIN_ID
        assert result[0].location == "westeurope"

    def test_public_network_access_enabled_with_inbound_ip_rules(self):
        result = execute(
            domain(
                public_network_access="Enabled",
                inbound_ip_rules=["203.0.113.0/24", "198.51.100.7"],
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} restricts public network access to selected addresses: publicNetworkAccess is Enabled and it has 2 inbound IP rule(s) that do not cover every address."
        )

    def test_public_network_access_enabled_without_inbound_ip_rules(self):
        result = execute(domain(public_network_access="Enabled"))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and it has no inbound IP rules."
        )
        assert result[0].resource_id == DOMAIN_ID

    def test_inbound_ip_rule_covering_every_address(self):
        result = execute(
            domain(
                public_network_access="Enabled",
                inbound_ip_rules=["203.0.113.0/24", "0.0.0.0/0"],
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and its 2 inbound IP rule(s) together cover every address."
        )

    def test_inbound_ip_rules_covering_every_address_together(self):
        result = execute(
            domain(
                public_network_access="Enabled",
                inbound_ip_rules=["0.0.0.0/1", "128.0.0.0/1"],
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_public_network_access_not_set(self):
        # The property did not come back from ARM: never a PASS on its own,
        # and the text says it was not set.
        result = execute(domain())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is not set and it has no inbound IP rules."
        )
