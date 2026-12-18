from unittest import mock

from azure.core.exceptions import HttpResponseError
from pydantic.v1 import BaseModel

from prowler.providers.azure.lib.service.generic_resource import (
    AzureGenericResourceService,
    closed_public_network_access_text,
    cover_every_address,
    is_public_network_access_closed,
    optional_bool,
    optional_str,
    shown,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)
from tests.providers.azure.generic_resource_fixtures import (
    GENERIC_RESOURCE_CLIENT,
    arm_id,
    arm_resource,
    generic_arm_client,
    patch_generic_arm_client,
)

RESOURCE_TYPE = "Microsoft.Example/widgets"
API_VERSION = "2024-01-01"


class Widget(BaseModel):
    id: str
    name: str
    flag: bool = None


def to_widget(_subscription, _client, resource):
    return Widget(
        id=resource.id, name=resource.name, flag=resource.properties.get("flag")
    )


def get_widgets(client):
    with patch_generic_arm_client(client):
        service = AzureGenericResourceService(set_mocked_azure_provider())
    return service._get_resources(RESOURCE_TYPE, API_VERSION, to_widget)


class Test_AzureGenericResourceService:
    def test_get_client(self):
        service = AzureGenericResourceService(set_mocked_azure_provider())
        assert (
            service.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_client_is_built_per_subscription_with_the_provider_settings(self):
        provider = set_mocked_azure_provider()
        client_class = mock.MagicMock()
        with mock.patch(GENERIC_RESOURCE_CLIENT, new=client_class):
            service = AzureGenericResourceService(provider)

        client_class.assert_called_once_with(
            credential=provider.session,
            subscription_id=AZURE_SUBSCRIPTION_NAME,
            base_url=provider.region_config.base_url,
            credential_scopes=provider.region_config.credential_scopes,
        )
        assert service.clients == {AZURE_SUBSCRIPTION_ID: client_class.return_value}

    def test_get_resources_lists_by_type_and_fetches_each_by_id(self):
        client = generic_arm_client(
            {
                arm_id(RESOURCE_TYPE, "b"): arm_resource(
                    RESOURCE_TYPE, "b", {"flag": True}
                ),
                arm_id(RESOURCE_TYPE, "a"): arm_resource(
                    RESOURCE_TYPE, "a", {"flag": False}
                ),
                arm_id("Microsoft.Example/other", "c"): arm_resource(
                    "Microsoft.Example/other", "c", {"flag": True}
                ),
            }
        )

        widgets = get_widgets(client)

        client.resources.list.assert_called_once_with(
            filter="resourceType eq 'Microsoft.Example/widgets'"
        )
        assert sorted(
            call.args for call in client.resources.get_by_id.call_args_list
        ) == [
            (arm_id(RESOURCE_TYPE, "a"), API_VERSION),
            (arm_id(RESOURCE_TYPE, "b"), API_VERSION),
        ]
        # Keyed by subscription, then by resource ID, in a stable order.
        assert list(widgets) == [AZURE_SUBSCRIPTION_ID]
        assert list(widgets[AZURE_SUBSCRIPTION_ID]) == [
            arm_id(RESOURCE_TYPE, "a"),
            arm_id(RESOURCE_TYPE, "b"),
        ]
        assert widgets[AZURE_SUBSCRIPTION_ID][arm_id(RESOURCE_TYPE, "a")] == Widget(
            id=arm_id(RESOURCE_TYPE, "a"), name="a", flag=False
        )
        assert widgets[AZURE_SUBSCRIPTION_ID][arm_id(RESOURCE_TYPE, "b")].flag is True

    def test_get_resources_no_resources(self):
        assert get_widgets(generic_arm_client({})) == {AZURE_SUBSCRIPTION_ID: {}}

    def test_get_resources_listing_fails(self):
        client = generic_arm_client(
            {arm_id(RESOURCE_TYPE, "a"): arm_resource(RESOURCE_TYPE, "a", {"flag": 1})},
            list_error=HttpResponseError("AuthorizationFailed"),
        )

        assert get_widgets(client) == {AZURE_SUBSCRIPTION_ID: {}}
        client.resources.get_by_id.assert_not_called()

    def test_get_resources_keeps_resources_listed_before_a_failing_page(self):
        client = generic_arm_client(
            {arm_id(RESOURCE_TYPE, "a"): arm_resource(RESOURCE_TYPE, "a", {"flag": 1})}
        )
        first_page = list(
            client.resources.list(filter=f"resourceType eq '{RESOURCE_TYPE}'")
        )

        def failing_pager(**_kwargs):
            yield from first_page
            raise HttpResponseError("TooManyRequests")

        client.resources.list.side_effect = failing_pager

        widgets = get_widgets(client)

        assert list(widgets[AZURE_SUBSCRIPTION_ID]) == [arm_id(RESOURCE_TYPE, "a")]

    def test_get_resources_leaves_out_a_resource_that_cannot_be_fetched(self):
        client = generic_arm_client(
            {
                arm_id(RESOURCE_TYPE, "readable"): arm_resource(
                    RESOURCE_TYPE, "readable", {"flag": True}
                ),
                arm_id(RESOURCE_TYPE, "forbidden"): arm_resource(
                    RESOURCE_TYPE, "forbidden", {"flag": True}
                ),
            },
            failures={
                arm_id(RESOURCE_TYPE, "forbidden"): HttpResponseError(
                    "AuthorizationFailed"
                )
            },
        )

        widgets = get_widgets(client)

        assert list(widgets[AZURE_SUBSCRIPTION_ID]) == [
            arm_id(RESOURCE_TYPE, "readable")
        ]

    def test_get_resources_leaves_out_a_resource_returned_without_properties(self):
        client = generic_arm_client(
            {
                arm_id(RESOURCE_TYPE, "readable"): arm_resource(
                    RESOURCE_TYPE, "readable", {"flag": True}
                ),
                arm_id(RESOURCE_TYPE, "absent"): arm_resource(RESOURCE_TYPE, "absent"),
                arm_id(RESOURCE_TYPE, "empty"): arm_resource(
                    RESOURCE_TYPE, "empty", {}
                ),
            }
        )

        widgets = get_widgets(client)

        assert list(widgets[AZURE_SUBSCRIPTION_ID]) == [
            arm_id(RESOURCE_TYPE, "readable")
        ]

    def test_get_resources_leaves_out_a_resource_the_model_rejects(self):
        client = generic_arm_client(
            {
                arm_id(RESOURCE_TYPE, "readable"): arm_resource(
                    RESOURCE_TYPE, "readable", {"flag": True}
                ),
                arm_id(RESOURCE_TYPE, "odd"): arm_resource(
                    RESOURCE_TYPE, "odd", {"flag": {"not": "a bool"}}
                ),
            }
        )

        widgets = get_widgets(client)

        assert list(widgets[AZURE_SUBSCRIPTION_ID]) == [
            arm_id(RESOURCE_TYPE, "readable")
        ]

    def test_get_json_returns_the_body_as_arm_sent_it(self):
        listing_id = f"{arm_id(RESOURCE_TYPE, 'a')}/children"
        listing = {"value": [{"name": "child"}], "nextLink": ""}
        client = generic_arm_client({listing_id: listing})

        assert (
            AzureGenericResourceService._get_json(client, listing_id, API_VERSION)
            == listing
        )
        args, kwargs = client.resources.get_by_id.call_args
        assert args == (listing_id, API_VERSION)
        assert callable(kwargs["cls"])


class Test_generic_resource_helpers:
    def test_optional_str(self):
        assert optional_str("Enabled") == "Enabled"
        assert optional_str("") is None
        assert optional_str(None) is None
        assert optional_str(True) is None

    def test_optional_bool(self):
        assert optional_bool(True) is True
        assert optional_bool(False) is False
        assert optional_bool("true") is True
        assert optional_bool("False") is False
        assert optional_bool(None) is None
        assert optional_bool("Disabled") is None
        assert optional_bool(0) is None

    def test_shown(self):
        assert shown(None) == "not set"
        assert shown(True) == "true"
        assert shown(False) == "false"
        assert shown("Enabled") == "Enabled"

    def test_is_public_network_access_closed(self):
        assert is_public_network_access_closed("Disabled")
        assert is_public_network_access_closed("disabled")
        assert is_public_network_access_closed("SecuredByPerimeter")
        assert not is_public_network_access_closed("Enabled")
        # Unset is never read as closed.
        assert not is_public_network_access_closed(None)
        assert not is_public_network_access_closed("")

    def test_closed_public_network_access_text(self):
        assert (
            closed_public_network_access_text("Disabled")
            == "is not reachable from the public internet: publicNetworkAccess is Disabled"
        )
        assert (
            closed_public_network_access_text("SecuredByPerimeter")
            == "only accepts the public traffic its network security perimeter allows: publicNetworkAccess is SecuredByPerimeter"
        )

    def test_cover_every_address(self):
        assert cover_every_address(["0.0.0.0/0"])
        assert cover_every_address(["::/0"])
        assert cover_every_address(["10.0.0.0/8", "0.0.0.0/0"])
        # Two halves of the IPv4 space are the whole of it.
        assert cover_every_address(["0.0.0.0/1", "128.0.0.0/1"])
        assert not cover_every_address([])
        assert not cover_every_address(["0.0.0.0/1"])
        assert not cover_every_address(["0.0.0.0/1", "128.0.0.0/2"])
        assert not cover_every_address(["10.0.0.0/8", "203.0.113.7"])
        # Half of IPv4 and half of IPv6 do not add up to either space.
        assert not cover_every_address(["0.0.0.0/1", "8000::/1"])
        assert not cover_every_address(["not-an-address"])
