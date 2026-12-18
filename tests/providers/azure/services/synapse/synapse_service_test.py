from unittest import mock

from azure.core.exceptions import HttpResponseError

from prowler.providers.azure.services.synapse.synapse_service import (
    API_VERSION,
    RESOURCE_TYPE,
    FirewallRule,
    Synapse,
    Workspace,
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

WORKSPACE_ID = arm_id(RESOURCE_TYPE, "analytics-prod")
FIREWALL_RULES_ID = f"{WORKSPACE_ID}/firewallRules"
CONNECTIVITY_ENDPOINTS = {
    "web": "https://web.azuresynapse.net?workspace=%2fsubscriptions%2fx",
    "dev": "https://analytics-prod.dev.azuresynapse.net",
    "sql": "analytics-prod.sql.azuresynapse.net",
    "sqlOnDemand": "analytics-prod-ondemand.sql.azuresynapse.net",
}


def firewall_rule(name: str, start: str, end: str) -> dict:
    return {
        "id": f"{FIREWALL_RULES_ID}/{name}",
        "name": name,
        "type": f"{RESOURCE_TYPE}/firewallRules",
        "properties": {
            "startIpAddress": start,
            "endIpAddress": end,
            "provisioningState": "Succeeded",
        },
    }


def workspace_bodies(firewall_listing=None, properties=None) -> dict:
    bodies = {
        WORKSPACE_ID: arm_resource(
            RESOURCE_TYPE,
            "analytics-prod",
            (
                {
                    "publicNetworkAccess": "Enabled",
                    "connectivityEndpoints": CONNECTIVITY_ENDPOINTS,
                }
                if properties is None
                else properties
            ),
        )
    }
    if firewall_listing is not None:
        bodies[FIREWALL_RULES_ID] = firewall_listing
    return bodies


def build_service(client):
    with patch_generic_arm_client(client):
        return Synapse(set_mocked_azure_provider())


def get_workspace(client) -> Workspace:
    return build_service(client).workspaces[AZURE_SUBSCRIPTION_ID][WORKSPACE_ID]


class Test_Synapse_Service:
    def test_get_client(self):
        synapse = build_service(generic_arm_client({}))
        assert list(synapse.clients) == [AZURE_SUBSCRIPTION_ID]

    def test_get_client_class(self):
        # The real client class, built without letting it list anything.
        with mock.patch.object(Synapse, "_get_resources", return_value={}):
            synapse = Synapse(set_mocked_azure_provider())
        assert (
            synapse.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_get_workspaces_no_workspaces(self):
        synapse = build_service(generic_arm_client({}))
        assert synapse.workspaces == {AZURE_SUBSCRIPTION_ID: {}}

    def test_get_workspaces(self):
        client = generic_arm_client(
            workspace_bodies(
                {
                    "value": [
                        firewall_rule("office", "203.0.113.1", "203.0.113.254"),
                        firewall_rule("allowAll", "0.0.0.0", "255.255.255.255"),
                    ]
                }
            )
        )

        synapse = build_service(client)

        client.resources.list.assert_called_once_with(
            filter="resourceType eq 'Microsoft.Synapse/workspaces'"
        )
        calls = client.resources.get_by_id.call_args_list
        assert [call.args for call in calls] == [
            (WORKSPACE_ID, API_VERSION),
            (FIREWALL_RULES_ID, API_VERSION),
        ]
        assert synapse.workspaces == {
            AZURE_SUBSCRIPTION_ID: {
                WORKSPACE_ID: Workspace(
                    id=WORKSPACE_ID,
                    name="analytics-prod",
                    location=LOCATION,
                    connectivity_endpoints=CONNECTIVITY_ENDPOINTS,
                    public_network_access="Enabled",
                    firewall_rules=[
                        FirewallRule(
                            name="office",
                            start_ip_address="203.0.113.1",
                            end_ip_address="203.0.113.254",
                        ),
                        FirewallRule(
                            name="allowAll",
                            start_ip_address="0.0.0.0",
                            end_ip_address="255.255.255.255",
                        ),
                    ],
                    firewall_rules_read=True,
                )
            }
        }

    def test_get_workspaces_without_firewall_rules(self):
        workspace = get_workspace(generic_arm_client(workspace_bodies({"value": []})))

        assert workspace.firewall_rules == []
        assert workspace.firewall_rules_read is True

    def test_get_workspaces_keeps_unset_properties_as_none(self):
        workspace = get_workspace(
            generic_arm_client(
                workspace_bodies(
                    {"value": []}, properties={"provisioningState": "Succeeded"}
                )
            )
        )

        assert workspace.public_network_access is None
        assert workspace.connectivity_endpoints == {}

    def test_get_workspaces_keeps_a_workspace_whose_firewall_rules_cannot_be_read(
        self,
    ):
        client = generic_arm_client(
            workspace_bodies(),
            failures={FIREWALL_RULES_ID: HttpResponseError("AuthorizationFailed")},
        )

        workspace = get_workspace(client)

        # The workspace's own properties were read; only its rules are unknown.
        assert workspace.public_network_access == "Enabled"
        assert workspace.firewall_rules == []
        assert workspace.firewall_rules_read is False

    def test_get_workspaces_firewall_rules_with_more_pages(self):
        workspace = get_workspace(
            generic_arm_client(
                workspace_bodies(
                    {
                        "value": [
                            firewall_rule("office", "203.0.113.1", "203.0.113.254")
                        ],
                        "nextLink": "https://management.azure.com/next-page",
                    }
                )
            )
        )

        # Only the first page was read: the rules are not the complete list.
        assert workspace.firewall_rules == []
        assert workspace.firewall_rules_read is False

    def test_get_workspaces_firewall_rules_in_an_unexpected_shape(self):
        for listing in (
            {},
            {"value": None},
            {"value": [{"name": "office", "properties": {}}]},
            {"value": [firewall_rule("office", "2001:db8::1", "2001:db8::2")]},
            {"value": [firewall_rule("office", "not-an-address", "203.0.113.254")]},
        ):
            workspace = get_workspace(generic_arm_client(workspace_bodies(listing)))

            assert workspace.firewall_rules == []
            assert workspace.firewall_rules_read is False

    def test_get_workspaces_leaves_out_a_workspace_that_cannot_be_read(self):
        other_id = arm_id(RESOURCE_TYPE, "analytics-dev")
        bodies = workspace_bodies({"value": []})
        bodies[other_id] = arm_resource(
            RESOURCE_TYPE, "analytics-dev", {"publicNetworkAccess": "Enabled"}
        )
        client = generic_arm_client(
            bodies, failures={other_id: HttpResponseError("AuthorizationFailed")}
        )

        synapse = build_service(client)

        assert list(synapse.workspaces[AZURE_SUBSCRIPTION_ID]) == [WORKSPACE_ID]

    def test_get_workspaces_listing_fails(self):
        client = generic_arm_client(
            {}, list_error=HttpResponseError("AuthorizationFailed")
        )

        assert build_service(client).workspaces == {AZURE_SUBSCRIPTION_ID: {}}
