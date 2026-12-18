"""Azure services read through the generic ARM client.

Resource types that have no dedicated ``azure-mgmt-*`` dependency are read with
``azure-mgmt-resource``, which is already a dependency: ``resources.list``
finds the resources of one type and ``resources.get_by_id`` returns each one at
the API version of its own resource provider, with ``properties`` as a dict.

Reading rules shared by every service built on this module:

- A subscription whose listing fails is logged and yields no resources.
- A resource whose own properties cannot be fetched is logged and left out, so
  no check reports on settings nobody read.
- A property ARM did not return is stored as ``None`` and never turned into a
  value here. Checks decide what an unset property means and say so.
"""

from functools import partial
from ipaddress import collapse_addresses, ip_network
from typing import Any, Callable, Optional

from azure.mgmt.resource import ResourceManagementClient

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.service import AzureService

# Values of ``properties.publicNetworkAccess`` that close the public endpoint.
# ``SecuredByPerimeter`` hands inbound traffic to a network security perimeter.
NOT_PUBLIC_NETWORK_ACCESS_VALUES = frozenset({"disabled", "securedbyperimeter"})


class AzureGenericResourceService(AzureService):
    """Base for Azure services read with ``ResourceManagementClient``."""

    def __init__(self, provider: AzureProvider):
        super().__init__(ResourceManagementClient, provider)

    def _get_resources(
        self,
        resource_type: str,
        api_version: str,
        to_model: Callable[[str, Any, Any], Any],
    ) -> dict[str, dict[str, Any]]:
        """Read every resource of one type in every audited subscription.

        Args:
            resource_type: ARM type, for example ``Microsoft.ServiceBus/namespaces``.
            api_version: API version of that type's resource provider.
            to_model: Called with ``(subscription, client, resource)`` for each
                resource read; returns the model to store. Its ``id`` is the key.

        Returns:
            Models keyed by subscription name, then by resource ID.
        """
        resources = {}
        for subscription, client in (self.clients or {}).items():
            resources[subscription] = {}
            listed = self._list_resources(subscription, client, resource_type)
            models = self.__threading_call__(
                partial(
                    self._read_resource, subscription, client, api_version, to_model
                ),
                listed,
            )
            # Threads finish in any order; sort so findings come out stable.
            for model in sorted(models, key=lambda model: model.id):
                resources[subscription][model.id] = model
        return resources

    @staticmethod
    def _list_resources(subscription: str, client: Any, resource_type: str) -> list:
        """List the resources of one type in a subscription.

        The listing returns identifiers only (no ``properties``). Resources
        listed before a failing page are kept: each is evaluated on its own.
        """
        listed = []
        try:
            for resource in client.resources.list(
                filter=f"resourceType eq '{resource_type}'"
            ):
                listed.append(resource)
        except Exception as error:
            logger.error(
                f"Subscription name: {subscription} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return listed

    @staticmethod
    def _read_resource(
        subscription: str,
        client: Any,
        api_version: str,
        to_model: Callable[[str, Any, Any], Any],
        listed_resource: Any,
    ) -> Optional[Any]:
        """Fetch one listed resource by ID and map it to its model.

        Returns:
            The model, or ``None`` when the resource could not be read. It is
            then left out of the service, so checks report nothing for it
            instead of a verdict on properties that were never fetched.
        """
        resource_id = getattr(listed_resource, "id", None)
        try:
            resource = client.resources.get_by_id(resource_id, api_version)
            if not isinstance(resource.properties, dict) or not resource.properties:
                raise ValueError("ARM returned the resource without properties")
            return to_model(subscription, client, resource)
        except Exception as error:
            logger.error(
                f"Subscription name: {subscription} -- Resource: {resource_id} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None

    @staticmethod
    def _get_json(client: Any, resource_id: str, api_version: str) -> Any:
        """GET an ARM ID and return the response body as ARM sent it.

        For collection responses (``{"value": [...]}``), which the
        ``GenericResource`` model that ``get_by_id`` deserializes into drops.
        """
        return client.resources.get_by_id(
            resource_id,
            api_version,
            cls=lambda pipeline_response, _deserialized, _headers: (
                pipeline_response.http_response.json()
            ),
        )


def optional_str(value: Any) -> Optional[str]:
    """Return a non-empty string property, or ``None`` when ARM did not set it."""
    return value if isinstance(value, str) and value else None


def optional_bool(value: Any) -> Optional[bool]:
    """Return a boolean property, or ``None`` when ARM did not set it."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def shown(value: Any) -> str:
    """Render a property for ``status_extended``; an unset one reads "not set"."""
    if value is None:
        return "not set"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def is_public_network_access_closed(value: Optional[str]) -> bool:
    """True only when ``publicNetworkAccess`` was read and closes the public endpoint.

    An unset property is not closed: these services allow public network
    access unless it is turned off.
    """
    return isinstance(value, str) and value.lower() in NOT_PUBLIC_NETWORK_ACCESS_VALUES


def closed_public_network_access_text(value: str) -> str:
    """Say how a closing ``publicNetworkAccess`` value limits the public endpoint."""
    if value.lower() == "securedbyperimeter":
        return f"only accepts the public traffic its network security perimeter allows: publicNetworkAccess is {value}"
    return f"is not reachable from the public internet: publicNetworkAccess is {value}"


def cover_every_address(cidrs: list[str]) -> bool:
    """True when IP rules in CIDR notation together cover a whole address space.

    Rules are combined, so `0.0.0.0/1` with `128.0.0.0/1` counts the same as
    `0.0.0.0/0`. A rule that is not an address or a range covers nothing.
    """
    networks = []
    for cidr in cidrs:
        try:
            networks.append(ip_network(cidr, strict=False))
        except ValueError:
            continue
    for version in (4, 6):
        merged = list(
            collapse_addresses(
                network for network in networks if network.version == version
            )
        )
        if len(merged) == 1 and merged[0].prefixlen == 0:
            return True
    return False
