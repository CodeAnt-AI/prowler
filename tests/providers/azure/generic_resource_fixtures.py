"""Stand-in for the generic ARM client used by services built on
``prowler.providers.azure.lib.service.generic_resource``.

Responses are built by deserializing ARM JSON through the SDK's own models, so
the services under test see the shapes ``azure-mgmt-resource`` really returns:
a listing without ``properties`` and a fetched resource whose ``properties``
is a dict.
"""

import re
from unittest import mock

from azure.core.exceptions import ResourceNotFoundError
from azure.mgmt.resource.resources.models import (
    GenericResource,
    GenericResourceExpanded,
)

from tests.providers.azure.azure_fixtures import AZURE_SUBSCRIPTION_ID

GENERIC_RESOURCE_CLIENT = (
    "prowler.providers.azure.lib.service.generic_resource.ResourceManagementClient"
)
RESOURCE_GROUP = "rg-test"
LOCATION = "westeurope"


def arm_id(resource_type: str, name: str) -> str:
    """Build the ARM ID of a resource in the test subscription."""
    return f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/{resource_type}/{name}"


def arm_resource(resource_type: str, name: str, properties=None, **top_level) -> dict:
    """Build the ARM JSON of a resource; ``properties`` is omitted when None."""
    body = {
        "id": arm_id(resource_type, name),
        "name": name,
        "type": resource_type,
        "location": LOCATION,
        **top_level,
    }
    if properties is not None:
        body["properties"] = properties
    return body


def generic_arm_client(
    bodies: dict, failures: dict = None, list_error: Exception = None
) -> mock.MagicMock:
    """Build a fake ``ResourceManagementClient``.

    Args:
        bodies: ARM ID -> JSON body returned by ``resources.get_by_id``. Bodies
            that carry a ``type`` are also returned by ``resources.list`` for
            that type, stripped of their properties as ARM's listing does.
        failures: ARM ID -> exception ``resources.get_by_id`` raises for it.
            A resource in both dicts is listed but cannot be fetched.
        list_error: Raised by ``resources.list`` when set.
    """
    failures = failures or {}
    client = mock.MagicMock()

    def list_resources(filter=None, **_kwargs):
        if list_error:
            raise list_error
        resource_type = re.fullmatch(r"resourceType eq '(.+)'", filter).group(1)
        return iter(
            [
                GenericResourceExpanded.deserialize(
                    {key: value for key, value in body.items() if key != "properties"}
                )
                for body in bodies.values()
                if str(body.get("type", "")).lower() == resource_type.lower()
            ]
        )

    def get_by_id(resource_id, api_version, cls=None, **_kwargs):
        if resource_id in failures:
            raise failures[resource_id]
        if resource_id not in bodies:
            raise ResourceNotFoundError(f"{resource_id} not found")
        body = bodies[resource_id]
        if cls:
            pipeline_response = mock.MagicMock()
            pipeline_response.http_response.json.return_value = body
            return cls(pipeline_response, None, {})
        return GenericResource.deserialize(body)

    client.resources.list.side_effect = list_resources
    client.resources.get_by_id.side_effect = get_by_id
    return client


def patch_generic_arm_client(client: mock.MagicMock):
    """Patch the client class the generic service builds, to return ``client``."""
    return mock.patch(GENERIC_RESOURCE_CLIENT, new=mock.MagicMock(return_value=client))
