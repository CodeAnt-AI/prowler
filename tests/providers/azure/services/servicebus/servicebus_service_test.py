from unittest import mock

from azure.core.exceptions import HttpResponseError

from prowler.providers.azure.services.servicebus.servicebus_service import (
    API_VERSION,
    RESOURCE_TYPE,
    Namespace,
    NetworkRuleSet,
    ServiceBus,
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

NAMESPACE_ID = arm_id(RESOURCE_TYPE, "orders-prod")
RULE_SET_ID = f"{NAMESPACE_ID}/networkRuleSets/default"
ENDPOINT = "https://orders-prod.servicebus.windows.net:443/"


def rule_set(properties: dict) -> dict:
    return {
        "id": RULE_SET_ID,
        "name": "default",
        "type": f"{RESOURCE_TYPE}/networkRuleSets",
        "properties": properties,
    }


def build_service(client):
    with patch_generic_arm_client(client):
        return ServiceBus(set_mocked_azure_provider())


class Test_ServiceBus_Service:
    def test_get_client(self):
        servicebus = build_service(generic_arm_client({}))
        assert list(servicebus.clients) == [AZURE_SUBSCRIPTION_ID]

    def test_get_client_class(self):
        # The real client class, built without letting it list anything.
        with mock.patch.object(ServiceBus, "_get_resources", return_value={}):
            servicebus = ServiceBus(set_mocked_azure_provider())
        assert (
            servicebus.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_get_namespaces_no_namespaces(self):
        servicebus = build_service(generic_arm_client({}))
        assert servicebus.namespaces == {AZURE_SUBSCRIPTION_ID: {}}

    def test_get_namespaces(self):
        client = generic_arm_client(
            {
                NAMESPACE_ID: arm_resource(
                    RESOURCE_TYPE,
                    "orders-prod",
                    {
                        "publicNetworkAccess": "Enabled",
                        "disableLocalAuth": True,
                        "serviceBusEndpoint": ENDPOINT,
                    },
                    sku={"name": "Premium", "tier": "Premium"},
                ),
                RULE_SET_ID: rule_set(
                    {
                        "defaultAction": "Deny",
                        "publicNetworkAccess": "Enabled",
                        "ipRules": [
                            {"ipMask": "203.0.113.0/24", "action": "Allow"},
                            {"ipMask": "198.51.100.7", "action": "Allow"},
                        ],
                        "virtualNetworkRules": [
                            {"subnet": {"id": "/subscriptions/x/subnets/a"}}
                        ],
                    }
                ),
            }
        )

        servicebus = build_service(client)

        client.resources.list.assert_called_once_with(
            filter="resourceType eq 'Microsoft.ServiceBus/namespaces'"
        )
        assert [call.args for call in client.resources.get_by_id.call_args_list] == [
            (NAMESPACE_ID, API_VERSION),
            (RULE_SET_ID, API_VERSION),
        ]
        assert servicebus.namespaces == {
            AZURE_SUBSCRIPTION_ID: {
                NAMESPACE_ID: Namespace(
                    id=NAMESPACE_ID,
                    name="orders-prod",
                    location=LOCATION,
                    sku="Premium",
                    endpoint=ENDPOINT,
                    public_network_access="Enabled",
                    disable_local_auth=True,
                    network_rule_set=NetworkRuleSet(
                        default_action="Deny",
                        public_network_access="Enabled",
                        ip_rules=["203.0.113.0/24", "198.51.100.7"],
                        virtual_network_rules=1,
                    ),
                )
            }
        }

    def test_get_namespaces_keeps_unset_properties_as_none(self):
        client = generic_arm_client(
            {
                NAMESPACE_ID: arm_resource(
                    RESOURCE_TYPE, "orders-prod", {"status": "Active"}
                ),
                RULE_SET_ID: rule_set({}),
            }
        )

        namespace = build_service(client).namespaces[AZURE_SUBSCRIPTION_ID][
            NAMESPACE_ID
        ]

        assert namespace.sku is None
        assert namespace.endpoint is None
        assert namespace.public_network_access is None
        assert namespace.disable_local_auth is None
        assert namespace.network_rule_set == NetworkRuleSet(
            default_action=None,
            public_network_access=None,
            ip_rules=[],
            virtual_network_rules=0,
        )

    def test_get_namespaces_keeps_a_namespace_whose_rule_set_cannot_be_read(self):
        client = generic_arm_client(
            {
                NAMESPACE_ID: arm_resource(
                    RESOURCE_TYPE,
                    "orders-prod",
                    {"publicNetworkAccess": "Enabled", "disableLocalAuth": False},
                )
            },
            failures={RULE_SET_ID: HttpResponseError("AuthorizationFailed")},
        )

        namespace = build_service(client).namespaces[AZURE_SUBSCRIPTION_ID][
            NAMESPACE_ID
        ]

        # The namespace's own properties were read; only the rule set is unknown.
        assert namespace.public_network_access == "Enabled"
        assert namespace.disable_local_auth is False
        assert namespace.network_rule_set is None

    def test_get_namespaces_rule_set_returned_without_properties(self):
        client = generic_arm_client(
            {
                NAMESPACE_ID: arm_resource(
                    RESOURCE_TYPE, "orders-prod", {"publicNetworkAccess": "Enabled"}
                ),
                RULE_SET_ID: {"id": RULE_SET_ID, "name": "default"},
            }
        )

        namespace = build_service(client).namespaces[AZURE_SUBSCRIPTION_ID][
            NAMESPACE_ID
        ]

        assert namespace.network_rule_set is None

    def test_get_namespaces_leaves_out_a_namespace_that_cannot_be_read(self):
        other_id = arm_id(RESOURCE_TYPE, "orders-dev")
        client = generic_arm_client(
            {
                NAMESPACE_ID: arm_resource(
                    RESOURCE_TYPE, "orders-prod", {"status": "Active"}
                ),
                RULE_SET_ID: rule_set({"defaultAction": "Allow"}),
                other_id: arm_resource(
                    RESOURCE_TYPE, "orders-dev", {"status": "Active"}
                ),
            },
            failures={other_id: HttpResponseError("AuthorizationFailed")},
        )

        servicebus = build_service(client)

        assert list(servicebus.namespaces[AZURE_SUBSCRIPTION_ID]) == [NAMESPACE_ID]

    def test_get_namespaces_listing_fails(self):
        client = generic_arm_client(
            {}, list_error=HttpResponseError("AuthorizationFailed")
        )

        assert build_service(client).namespaces == {AZURE_SUBSCRIPTION_ID: {}}
