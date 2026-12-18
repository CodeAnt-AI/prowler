from unittest import mock

from prowler.providers.azure.services.eventhub.eventhub_service import (
    Namespace,
    NetworkRuleSet,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    generic_arm_client,
    patch_generic_arm_client,
)

CHECK = "prowler.providers.azure.services.eventhub.eventhub_namespace_not_publicly_accessible.eventhub_namespace_not_publicly_accessible"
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
        from prowler.providers.azure.services.eventhub.eventhub_namespace_not_publicly_accessible.eventhub_namespace_not_publicly_accessible import (
            eventhub_namespace_not_publicly_accessible,
        )

        return eventhub_namespace_not_publicly_accessible().execute()


def namespace(sku="Standard", **posture) -> dict:
    return {
        AZURE_SUBSCRIPTION_ID: {
            NAMESPACE_ID: Namespace(
                id=NAMESPACE_ID,
                name="telemetry-prod",
                location="westeurope",
                sku=sku,
                endpoint="https://telemetry-prod.servicebus.windows.net:443/",
                **posture,
            )
        }
    }


class Test_eventhub_namespace_not_publicly_accessible:
    def test_no_subscriptions(self):
        assert execute({}) == []

    def test_no_namespaces(self):
        assert execute({AZURE_SUBSCRIPTION_ID: {}}) == []

    def test_public_network_access_disabled(self):
        result = execute(
            namespace(
                public_network_access="Disabled",
                network_rule_set=NetworkRuleSet(default_action="Allow"),
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} is not reachable from the public internet: publicNetworkAccess is Disabled."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_name == "telemetry-prod"
        assert result[0].resource_id == NAMESPACE_ID
        assert result[0].location == "westeurope"

    def test_public_network_access_secured_by_perimeter(self):
        result = execute(
            namespace(
                public_network_access="SecuredByPerimeter",
                network_rule_set=NetworkRuleSet(default_action="Allow"),
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} only accepts the public traffic its network security perimeter allows: publicNetworkAccess is SecuredByPerimeter."
        )

    def test_public_network_access_disabled_and_rule_set_unreadable(self):
        # The namespace's own setting closes the endpoint: the rule set is not needed.
        result = execute(namespace(public_network_access="Disabled"))

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_public_network_access_disabled_on_the_rule_set_only(self):
        result = execute(
            namespace(
                network_rule_set=NetworkRuleSet(
                    default_action="Allow", public_network_access="Disabled"
                )
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} is not reachable from the public internet: publicNetworkAccess is Disabled."
        )

    def test_default_action_deny_with_ip_rules(self):
        result = execute(
            namespace(
                public_network_access="Enabled",
                network_rule_set=NetworkRuleSet(
                    default_action="Deny",
                    public_network_access="Enabled",
                    ip_rules=["203.0.113.0/24", "198.51.100.7"],
                    virtual_network_rules=1,
                ),
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} restricts public network access to selected networks: publicNetworkAccess is Enabled and networkRuleSets/default has defaultAction Deny with 2 IP rule(s) and 1 virtual network rule(s)."
        )

    def test_default_action_deny_with_only_a_virtual_network_rule(self):
        result = execute(
            namespace(
                public_network_access="Enabled",
                network_rule_set=NetworkRuleSet(
                    default_action="Deny", virtual_network_rules=1
                ),
            )
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_default_action_allow(self):
        result = execute(
            namespace(
                public_network_access="Enabled",
                network_rule_set=NetworkRuleSet(
                    default_action="Allow", ip_rules=["203.0.113.0/24"]
                ),
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and networkRuleSets/default has defaultAction Allow."
        )
        assert result[0].resource_id == NAMESPACE_ID

    def test_default_action_deny_without_rules(self):
        # Azure lets all traffic in when the deny default has no rules.
        result = execute(
            namespace(
                public_network_access="Enabled",
                network_rule_set=NetworkRuleSet(default_action="Deny"),
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and networkRuleSets/default has defaultAction Deny with no IP or virtual network rules, which Azure does not enforce."
        )

    def test_default_action_deny_with_ip_rules_covering_every_address(self):
        result = execute(
            namespace(
                public_network_access="Enabled",
                network_rule_set=NetworkRuleSet(
                    default_action="Deny", ip_rules=["0.0.0.0/1", "128.0.0.0/1"]
                ),
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled and networkRuleSets/default has defaultAction Deny but its 2 IP rule(s) together cover every address."
        )

    def test_properties_not_set(self):
        # Neither publicNetworkAccess nor defaultAction came back from ARM:
        # never a PASS, and the text says they were not set.
        result = execute(namespace(network_rule_set=NetworkRuleSet()))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is not set and networkRuleSets/default has defaultAction not set."
        )

    def test_rule_set_unreadable(self):
        # Public network access is open and the rule set could not be read:
        # the exposure is unknown, so there is no finding either way.
        assert execute(namespace(public_network_access="Enabled")) == []

    def test_rule_set_unreadable_and_public_network_access_not_set(self):
        assert execute(namespace()) == []

    def test_rule_set_unreadable_on_the_basic_tier(self):
        # The Basic tier has no IP firewall or virtual network rules, so an
        # unreadable rule set leaves nothing unknown.
        result = execute(namespace(sku="Basic", public_network_access="Enabled"))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} accepts traffic from any internet address: publicNetworkAccess is Enabled, its network rule set could not be read and the Basic tier does not support IP firewall or virtual network rules."
        )

    def test_rule_set_unreadable_on_the_basic_tier_with_public_network_access_disabled(
        self,
    ):
        result = execute(namespace(sku="Basic", public_network_access="Disabled"))

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_rule_set_unreadable_and_sku_not_read(self):
        assert execute(namespace(sku=None, public_network_access="Enabled")) == []

    def test_rule_set_unreadable_does_not_hide_other_namespaces(self):
        other_id = NAMESPACE_ID.replace("telemetry-prod", "telemetry-dev")
        namespaces = namespace(public_network_access="Enabled")
        namespaces[AZURE_SUBSCRIPTION_ID][other_id] = Namespace(
            id=other_id,
            name="telemetry-dev",
            location="westeurope",
            public_network_access="Enabled",
            network_rule_set=NetworkRuleSet(default_action="Allow"),
        )

        result = execute(namespaces)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == other_id
