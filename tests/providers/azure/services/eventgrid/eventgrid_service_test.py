from unittest import mock

from azure.core.exceptions import HttpResponseError

from prowler.providers.azure.services.eventgrid.eventgrid_service import (
    API_VERSION,
    DOMAIN_RESOURCE_TYPE,
    TOPIC_RESOURCE_TYPE,
    Domain,
    EventGrid,
    Topic,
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

TOPIC_ID = arm_id(TOPIC_RESOURCE_TYPE, "orders-topic")
DOMAIN_ID = arm_id(DOMAIN_RESOURCE_TYPE, "orders-domain")
TOPIC_ENDPOINT = "https://orders-topic.westeurope-1.eventgrid.azure.net/api/events"
DOMAIN_ENDPOINT = "https://orders-domain.westeurope-1.eventgrid.azure.net/api/events"


def build_service(client):
    with patch_generic_arm_client(client):
        return EventGrid(set_mocked_azure_provider())


class Test_EventGrid_Service:
    def test_get_client(self):
        eventgrid = build_service(generic_arm_client({}))
        assert list(eventgrid.clients) == [AZURE_SUBSCRIPTION_ID]

    def test_get_client_class(self):
        # The real client class, built without letting it list anything.
        with mock.patch.object(EventGrid, "_get_resources", return_value={}):
            eventgrid = EventGrid(set_mocked_azure_provider())
        assert (
            eventgrid.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_no_topics_or_domains(self):
        eventgrid = build_service(generic_arm_client({}))
        assert eventgrid.topics == {AZURE_SUBSCRIPTION_ID: {}}
        assert eventgrid.domains == {AZURE_SUBSCRIPTION_ID: {}}

    def test_get_topics_and_domains(self):
        client = generic_arm_client(
            {
                TOPIC_ID: arm_resource(
                    TOPIC_RESOURCE_TYPE,
                    "orders-topic",
                    {
                        "publicNetworkAccess": "Enabled",
                        "inboundIpRules": [
                            {"ipMask": "203.0.113.0/24", "action": "Allow"},
                            {"ipMask": "198.51.100.7"},
                        ],
                        "disableLocalAuth": True,
                        "endpoint": TOPIC_ENDPOINT,
                    },
                ),
                DOMAIN_ID: arm_resource(
                    DOMAIN_RESOURCE_TYPE,
                    "orders-domain",
                    {
                        "publicNetworkAccess": "Disabled",
                        "disableLocalAuth": False,
                        "endpoint": DOMAIN_ENDPOINT,
                    },
                ),
            }
        )

        eventgrid = build_service(client)

        assert [call.kwargs for call in client.resources.list.call_args_list] == [
            {"filter": "resourceType eq 'Microsoft.EventGrid/topics'"},
            {"filter": "resourceType eq 'Microsoft.EventGrid/domains'"},
        ]
        assert [call.args for call in client.resources.get_by_id.call_args_list] == [
            (TOPIC_ID, API_VERSION),
            (DOMAIN_ID, API_VERSION),
        ]
        assert eventgrid.topics == {
            AZURE_SUBSCRIPTION_ID: {
                TOPIC_ID: Topic(
                    id=TOPIC_ID,
                    name="orders-topic",
                    location=LOCATION,
                    endpoint=TOPIC_ENDPOINT,
                    public_network_access="Enabled",
                    inbound_ip_rules=["203.0.113.0/24", "198.51.100.7"],
                    disable_local_auth=True,
                )
            }
        }
        assert eventgrid.domains == {
            AZURE_SUBSCRIPTION_ID: {
                DOMAIN_ID: Domain(
                    id=DOMAIN_ID,
                    name="orders-domain",
                    location=LOCATION,
                    endpoint=DOMAIN_ENDPOINT,
                    public_network_access="Disabled",
                    inbound_ip_rules=[],
                    disable_local_auth=False,
                )
            }
        }
        assert isinstance(eventgrid.domains[AZURE_SUBSCRIPTION_ID][DOMAIN_ID], Domain)

    def test_keeps_unset_properties_as_none(self):
        client = generic_arm_client(
            {
                TOPIC_ID: arm_resource(
                    TOPIC_RESOURCE_TYPE,
                    "orders-topic",
                    {"provisioningState": "Succeeded"},
                ),
                DOMAIN_ID: arm_resource(
                    DOMAIN_RESOURCE_TYPE,
                    "orders-domain",
                    {"provisioningState": "Succeeded"},
                ),
            }
        )

        eventgrid = build_service(client)

        for resource in (
            eventgrid.topics[AZURE_SUBSCRIPTION_ID][TOPIC_ID],
            eventgrid.domains[AZURE_SUBSCRIPTION_ID][DOMAIN_ID],
        ):
            assert resource.public_network_access is None
            assert resource.disable_local_auth is None
            assert resource.endpoint is None
            assert resource.inbound_ip_rules == []

    def test_leaves_out_a_resource_that_cannot_be_read(self):
        client = generic_arm_client(
            {
                TOPIC_ID: arm_resource(
                    TOPIC_RESOURCE_TYPE, "orders-topic", {"disableLocalAuth": True}
                ),
                DOMAIN_ID: arm_resource(
                    DOMAIN_RESOURCE_TYPE, "orders-domain", {"disableLocalAuth": True}
                ),
            },
            failures={TOPIC_ID: HttpResponseError("AuthorizationFailed")},
        )

        eventgrid = build_service(client)

        # The unreadable topic is left out; the domain is unaffected.
        assert eventgrid.topics == {AZURE_SUBSCRIPTION_ID: {}}
        assert list(eventgrid.domains[AZURE_SUBSCRIPTION_ID]) == [DOMAIN_ID]

    def test_listing_fails(self):
        client = generic_arm_client(
            {}, list_error=HttpResponseError("AuthorizationFailed")
        )

        eventgrid = build_service(client)

        assert eventgrid.topics == {AZURE_SUBSCRIPTION_ID: {}}
        assert eventgrid.domains == {AZURE_SUBSCRIPTION_ID: {}}
