import re
from json import loads
from typing import Any, Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService

# Network policy rules name collections as "collection/<name or pattern>".
COLLECTION_RESOURCE_PREFIX = "collection/"
# BatchGetCollection accepts at most 100 IDs per call.
BATCH_GET_COLLECTION_MAX_IDS = 100


class OpenSearchServerless(AWSService):
    """Amazon OpenSearch Serverless collections and their network policies.

    A collection has no network setting of its own: the account's network
    security policies grant access to the collections their rules match. Each
    region's network policies are read and matched against its collections.
    """

    def __init__(self, provider):
        super().__init__("opensearchserverless", provider)
        self.collections = {}
        self.__threading_call__(self._list_collections)
        regional_clients_with_collections = [
            regional_client
            for region, regional_client in self.regional_clients.items()
            if any(
                collection.region == region for collection in self.collections.values()
            )
        ]
        self.__threading_call__(
            self._batch_get_collection, regional_clients_with_collections
        )
        self.__threading_call__(
            self._get_network_policies, regional_clients_with_collections
        )
        self.__threading_call__(self._list_tags_for_resource, self.collections.values())

    def _regional_collections(self, region: str) -> list["Collection"]:
        return [
            collection
            for collection in self.collections.values()
            if collection.region == region
        ]

    def _list_collections(self, regional_client):
        logger.info("OpenSearchServerless - Listing collections...")
        try:
            kwargs = {}
            while True:
                response = regional_client.list_collections(**kwargs)
                for summary in response.get("collectionSummaries", []):
                    arn = summary["arn"]
                    if not self.audit_resources or (
                        is_resource_filtered(arn, self.audit_resources)
                    ):
                        self.collections[arn] = Collection(
                            id=summary["id"],
                            name=summary["name"],
                            arn=arn,
                            region=regional_client.region,
                            status=summary.get("status"),
                        )
                if not response.get("nextToken"):
                    break
                kwargs = {"nextToken": response["nextToken"]}
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _batch_get_collection(self, regional_client):
        """Add the type and the endpoints of the region's collections."""
        logger.info("OpenSearchServerless - Getting collection details...")
        try:
            collections = {
                collection.id: collection
                for collection in self._regional_collections(regional_client.region)
            }
            collection_ids = list(collections)
            for start in range(0, len(collection_ids), BATCH_GET_COLLECTION_MAX_IDS):
                response = regional_client.batch_get_collection(
                    ids=collection_ids[start : start + BATCH_GET_COLLECTION_MAX_IDS]
                )
                for detail in response.get("collectionDetails", []):
                    collection = collections.get(detail.get("id"))
                    if collection:
                        collection.type = detail.get("type")
                        collection.collection_endpoint = detail.get(
                            "collectionEndpoint"
                        )
                        collection.dashboard_endpoint = detail.get("dashboardEndpoint")
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_network_policies(self, regional_client):
        """Read the region's network policies and match them to its collections.

        A rule that was read and allows public access is always attached, so a
        collection it matches can be reported. The region counts as read only
        when every network policy was listed, fetched and understood; until
        then the absence of a public rule proves nothing, and
        `network_policies_read` stays False on the region's collections.
        """
        logger.info("OpenSearchServerless - Getting network policies...")
        region = regional_client.region
        rules = []
        policies_read = True
        policy_names = []
        try:
            kwargs = {"type": "network"}
            while True:
                response = regional_client.list_security_policies(**kwargs)
                for summary in response.get("securityPolicySummaries", []):
                    policy_names.append(summary["name"])
                if not response.get("nextToken"):
                    break
                kwargs = {"type": "network", "nextToken": response["nextToken"]}
        except Exception as error:
            policies_read = False
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        for policy_name in policy_names:
            try:
                policy = regional_client.get_security_policy(
                    type="network", name=policy_name
                )["securityPolicyDetail"]["policy"]
                rules.extend(parse_network_policy(policy_name, policy))
            except Exception as error:
                policies_read = False
                logger.error(
                    f"{region} -- Network policy {policy_name} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        for collection in self._regional_collections(region):
            matching_rules = [
                rule
                for rule in rules
                if any(
                    resource_matches(resource, collection.name)
                    for resource in rule.resources
                )
            ]
            collection.network_policies = sorted(
                {rule.policy_name for rule in matching_rules}
            )
            collection.public_network_rules = [
                rule for rule in matching_rules if rule.allow_from_public
            ]
            collection.network_policies_read = policies_read

    def _list_tags_for_resource(self, collection):
        logger.info("OpenSearchServerless - Listing tags...")
        try:
            regional_client = self.regional_clients[collection.region]
            collection.tags = regional_client.list_tags_for_resource(
                resourceArn=collection.arn
            ).get("tags", [])
        except Exception as error:
            logger.error(
                f"{collection.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


def parse_network_policy(policy_name: str, policy: Any) -> list["NetworkPolicyRule"]:
    """Flatten a network policy document into rules.

    The document is a list of blocks. Each block has `Rules` (a `ResourceType`
    of `collection` or `dashboard` and a list of `Resource` patterns) and one
    `AllowFromPublic` flag that applies to all of them.

    Raises:
        ValueError: The document does not have that shape. It may then grant
            public access in a way this parser does not see, so the caller
            must treat the policy as unread.
    """
    if isinstance(policy, str):
        policy = loads(policy)
    if not isinstance(policy, list):
        raise ValueError("network policy document is not a list")

    rules = []
    for block in policy:
        if (
            not isinstance(block, dict)
            or not isinstance(block.get("AllowFromPublic"), bool)
            or not isinstance(block.get("Rules"), list)
        ):
            raise ValueError("network policy block has an unexpected shape")
        for rule in block["Rules"]:
            if (
                not isinstance(rule, dict)
                or rule.get("ResourceType") not in ("collection", "dashboard")
                or not isinstance(rule.get("Resource"), list)
                or not all(
                    isinstance(resource, str)
                    and resource.startswith(COLLECTION_RESOURCE_PREFIX)
                    for resource in rule["Resource"]
                )
            ):
                raise ValueError("network policy rule has an unexpected shape")
            rules.append(
                NetworkPolicyRule(
                    policy_name=policy_name,
                    resource_type=rule["ResourceType"],
                    resources=rule["Resource"],
                    allow_from_public=block["AllowFromPublic"],
                )
            )
    return rules


def resource_matches(resource: str, collection_name: str) -> bool:
    """Check whether a network policy resource covers a collection.

    A resource is `collection/<name>` or `collection/<prefix>*`. `*` is read
    as "any run of characters" wherever it appears.
    """
    pattern = resource[len(COLLECTION_RESOURCE_PREFIX) :]
    regex = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.fullmatch(regex, collection_name) is not None


class NetworkPolicyRule(BaseModel):
    """One rule of a network policy, with its block's public access flag."""

    policy_name: str
    # "collection" is the OpenSearch API endpoint, "dashboard" is OpenSearch Dashboards.
    resource_type: str
    resources: list[str]
    allow_from_public: bool


class Collection(BaseModel):
    """Amazon OpenSearch Serverless collection."""

    id: str
    name: str
    arn: str
    region: str
    status: Optional[str] = None
    type: Optional[str] = None
    collection_endpoint: Optional[str] = None
    dashboard_endpoint: Optional[str] = None
    # Names of the network policies with a rule that matches the collection.
    network_policies: list[str] = []
    # Matching rules whose block sets AllowFromPublic to true.
    public_network_rules: list[NetworkPolicyRule] = []
    # True only when every network policy of the region was read.
    network_policies_read: bool = False
    tags: Optional[list] = []
