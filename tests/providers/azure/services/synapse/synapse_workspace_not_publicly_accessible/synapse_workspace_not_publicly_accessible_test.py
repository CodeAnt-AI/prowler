from unittest import mock

from prowler.providers.azure.services.synapse.synapse_service import (
    FirewallRule,
    Workspace,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    generic_arm_client,
    patch_generic_arm_client,
)

CHECK = "prowler.providers.azure.services.synapse.synapse_workspace_not_publicly_accessible.synapse_workspace_not_publicly_accessible"
WORKSPACE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg-test/providers/Microsoft.Synapse/workspaces/analytics-prod"
PREFIX = f"Synapse workspace analytics-prod from subscription {AZURE_SUBSCRIPTION_ID}"

OFFICE = FirewallRule(
    name="office", start_ip_address="203.0.113.1", end_ip_address="203.0.113.254"
)
AZURE_SERVICES = FirewallRule(
    name="AllowAllWindowsAzureIps", start_ip_address="0.0.0.0", end_ip_address="0.0.0.0"
)
ALLOW_ALL = FirewallRule(
    name="allowAll", start_ip_address="0.0.0.0", end_ip_address="255.255.255.255"
)
LOWER_HALF = FirewallRule(
    name="lower", start_ip_address="0.0.0.0", end_ip_address="127.255.255.255"
)
UPPER_HALF = FirewallRule(
    name="upper", start_ip_address="128.0.0.0", end_ip_address="255.255.255.255"
)


def execute(workspaces: dict) -> list:
    synapse_client = mock.MagicMock()
    synapse_client.workspaces = workspaces
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        # Importing the check builds its service client once. A fake ARM
        # client keeps that import from reaching Azure.
        patch_generic_arm_client(generic_arm_client({})),
        mock.patch(f"{CHECK}.synapse_client", new=synapse_client),
    ):
        from prowler.providers.azure.services.synapse.synapse_workspace_not_publicly_accessible.synapse_workspace_not_publicly_accessible import (
            synapse_workspace_not_publicly_accessible,
        )

        return synapse_workspace_not_publicly_accessible().execute()


def workspace(firewall_rules_read=True, **posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            WORKSPACE_ID: Workspace(
                id=WORKSPACE_ID,
                name="analytics-prod",
                location="westeurope",
                connectivity_endpoints={
                    "dev": "https://analytics-prod.dev.azuresynapse.net"
                },
                firewall_rules_read=firewall_rules_read,
                **posture,
            )
        }
    }


class Test_synapse_workspace_not_publicly_accessible:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_workspaces(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_public_network_access_disabled(self):
        result = execute(
            workspace(public_network_access="Disabled", firewall_rules=[ALLOW_ALL])
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} is not reachable from the public internet: publicNetworkAccess is Disabled."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "analytics-prod"
        assert result[0].resource_id == WORKSPACE_ID
        assert result[0].location == "westeurope"

    def test_public_network_access_disabled_and_firewall_rules_unreadable(self):
        # The workspace's own setting closes the endpoint: the rules are not needed.
        result = execute(
            workspace(public_network_access="Disabled", firewall_rules_read=False)
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_firewall_rules_limited_to_selected_addresses(self):
        result = execute(
            workspace(
                public_network_access="Enabled", firewall_rules=[OFFICE, AZURE_SERVICES]
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} restricts public network access to selected addresses: publicNetworkAccess is Enabled and its 2 IP firewall rule(s) do not admit every IPv4 address."
        )

    def test_no_firewall_rules(self):
        result = execute(workspace(public_network_access="Enabled"))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} admits no public address: publicNetworkAccess is Enabled but it has no IP firewall rules."
        )

    def test_firewall_rule_admitting_every_address(self):
        result = execute(
            workspace(
                public_network_access="Enabled", firewall_rules=[OFFICE, ALLOW_ALL]
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and IP firewall rule allowAll (0.0.0.0-255.255.255.255) admits every IPv4 address."
        )
        assert result[0].resource_id == WORKSPACE_ID

    def test_firewall_rules_admitting_every_address_together(self):
        result = execute(
            workspace(
                public_network_access="Enabled",
                firewall_rules=[UPPER_HALF, OFFICE, LOWER_HALF],
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and its 3 IP firewall rules together admit every IPv4 address."
        )

    def test_firewall_rules_leaving_a_gap(self):
        almost_upper_half = FirewallRule(
            name="upper", start_ip_address="128.0.0.1", end_ip_address="255.255.255.255"
        )

        result = execute(
            workspace(
                public_network_access="Enabled",
                firewall_rules=[LOWER_HALF, almost_upper_half],
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_public_network_access_not_set(self):
        # The property did not come back from ARM: it is never read as closed,
        # so the verdict comes from the firewall rules and the text says so.
        result = execute(workspace(firewall_rules=[ALLOW_ALL]))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is not set and IP firewall rule allowAll (0.0.0.0-255.255.255.255) admits every IPv4 address."
        )

    def test_firewall_rules_unreadable(self):
        # Public network access is open and the rules could not be read: the
        # exposure is unknown, so there is no finding either way.
        assert (
            execute(
                workspace(public_network_access="Enabled", firewall_rules_read=False)
            )
            == []
        )

    def test_firewall_rules_unreadable_and_public_network_access_not_set(self):
        assert execute(workspace(firewall_rules_read=False)) == []

    def test_firewall_rules_unreadable_does_not_hide_other_workspaces(self):
        other_id = WORKSPACE_ID.replace("analytics-prod", "analytics-dev")
        workspaces = workspace(
            public_network_access="Enabled", firewall_rules_read=False
        )
        workspaces[AZURE_SUBSCRIPTION_ID][other_id] = Workspace(
            id=other_id,
            name="analytics-dev",
            location="westeurope",
            public_network_access="Enabled",
            firewall_rules=[ALLOW_ALL],
            firewall_rules_read=True,
        )

        result = execute(workspaces)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == other_id
