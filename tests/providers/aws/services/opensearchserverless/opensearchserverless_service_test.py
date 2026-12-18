from json import dumps
from unittest.mock import patch

import botocore
import pytest
from botocore.exceptions import ClientError

from prowler.providers.aws.services.opensearchserverless.opensearchserverless_service import (
    NetworkPolicyRule,
    OpenSearchServerless,
    parse_network_policy,
    resource_matches,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    set_mocked_aws_provider,
)

make_api_call = botocore.client.BaseClient._make_api_call

LOGS_ID = "07tjusf2h91cunochc"
VECTORS_ID = "1iu5usc406kd4xuqlexs"
LOGS_ARN = (
    f"arn:aws:aoss:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:collection/{LOGS_ID}"
)
VECTORS_ARN = (
    f"arn:aws:aoss:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:collection/{VECTORS_ID}"
)
LOGS_ENDPOINT = f"https://{LOGS_ID}.{AWS_REGION_EU_WEST_1}.aoss.amazonaws.com"
LOGS_DASHBOARD = f"{LOGS_ENDPOINT}/_dashboards"

COLLECTIONS = [
    {"id": LOGS_ID, "name": "logs-prod", "arn": LOGS_ARN, "status": "ACTIVE"},
    {"id": VECTORS_ID, "name": "vectors", "arn": VECTORS_ARN, "status": "ACTIVE"},
]


def network_policy(allow_from_public: bool, *resources: str, types=None) -> list:
    """Build a network policy document with one block."""
    return [
        {
            "Rules": [
                {"ResourceType": resource_type, "Resource": list(resources)}
                for resource_type in (types or ["collection", "dashboard"])
            ],
            "AllowFromPublic": allow_from_public,
        }
    ]


def access_denied(operation_name: str) -> ClientError:
    return ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "not authorized"}},
        operation_name,
    )


def aoss_api(collections=None, policies=None, failing=(), calls=None):
    """Build a stand-in for botocore's API call, for OpenSearch Serverless only.

    Args:
        collections: Collection summaries, returned one per page.
        policies: Network policy name -> policy document.
        failing: Operation names, or (operation name, policy name) pairs,
            that raise AccessDeniedException.
        calls: List that receives every (operation name, parameters) made.
    """
    collections = COLLECTIONS if collections is None else collections
    policies = policies or {}

    def mock_make_api_call(self, operation_name, kwarg):
        if self.meta.service_model.service_name != "opensearchserverless":
            return make_api_call(self, operation_name, kwarg)
        if calls is not None:
            calls.append((operation_name, kwarg))
        if operation_name in failing:
            raise access_denied(operation_name)

        if operation_name == "ListCollections":
            # One collection per page, to exercise nextToken.
            index = int(kwarg.get("nextToken", 0))
            response = {"collectionSummaries": collections[index : index + 1]}
            if index + 1 < len(collections):
                response["nextToken"] = str(index + 1)
            return response
        if operation_name == "BatchGetCollection":
            return {
                "collectionDetails": [
                    {
                        "id": collection["id"],
                        "name": collection["name"],
                        "arn": collection["arn"],
                        "type": "TIMESERIES",
                        "collectionEndpoint": f"https://{collection['id']}.{AWS_REGION_EU_WEST_1}.aoss.amazonaws.com",
                        "dashboardEndpoint": f"https://{collection['id']}.{AWS_REGION_EU_WEST_1}.aoss.amazonaws.com/_dashboards",
                    }
                    for collection in collections
                    if collection["id"] in kwarg["ids"]
                ],
                "collectionErrorDetails": [],
            }
        if operation_name == "ListSecurityPolicies":
            assert kwarg["type"] == "network"
            return {
                "securityPolicySummaries": [
                    {"name": name, "type": "network"} for name in policies
                ]
            }
        if operation_name == "GetSecurityPolicy":
            assert kwarg["type"] == "network"
            if (operation_name, kwarg["name"]) in failing:
                raise access_denied(operation_name)
            return {
                "securityPolicyDetail": {
                    "name": kwarg["name"],
                    "type": "network",
                    "policy": policies[kwarg["name"]],
                }
            }
        if operation_name == "ListTagsForResource":
            return {"tags": [{"key": "env", "value": "prod"}]}
        raise AssertionError(f"unexpected OpenSearch Serverless call {operation_name}")

    return mock_make_api_call


def mock_generate_regional_clients(provider, service):
    regional_client = provider._session.current_session.client(
        service, region_name=AWS_REGION_EU_WEST_1
    )
    regional_client.region = AWS_REGION_EU_WEST_1
    return {AWS_REGION_EU_WEST_1: regional_client}


def build_service(**api) -> OpenSearchServerless:
    with (
        patch("botocore.client.BaseClient._make_api_call", new=aoss_api(**api)),
        patch(
            "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
            new=mock_generate_regional_clients,
        ),
    ):
        return OpenSearchServerless(set_mocked_aws_provider([AWS_REGION_EU_WEST_1]))


class Test_OpenSearchServerless_Service:
    def test_service(self):
        opensearchserverless = build_service()
        assert opensearchserverless.service == "opensearchserverless"

    def test_client(self):
        opensearchserverless = build_service()
        for regional_client in opensearchserverless.regional_clients.values():
            assert regional_client.__class__.__name__ == "OpenSearchServiceServerless"

    def test__get_session__(self):
        opensearchserverless = build_service()
        assert opensearchserverless.session.__class__.__name__ == "Session"

    def test_no_collections(self):
        calls = []

        opensearchserverless = build_service(collections=[], calls=calls)

        assert opensearchserverless.collections == {}
        # A region without collections is not asked for policies or details.
        assert [operation for operation, _ in calls] == ["ListCollections"]

    def test_list_collections_follows_next_token(self):
        calls = []

        opensearchserverless = build_service(calls=calls)

        assert [
            parameters
            for operation, parameters in calls
            if operation == "ListCollections"
        ] == [{}, {"nextToken": "1"}]
        assert list(opensearchserverless.collections) == [LOGS_ARN, VECTORS_ARN]
        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.id == LOGS_ID
        assert logs.name == "logs-prod"
        assert logs.arn == LOGS_ARN
        assert logs.region == AWS_REGION_EU_WEST_1
        assert logs.status == "ACTIVE"

    def test_batch_get_collection_and_tags(self):
        calls = []

        opensearchserverless = build_service(calls=calls)

        assert ("BatchGetCollection", {"ids": [LOGS_ID, VECTORS_ID]}) in calls
        assert ("ListTagsForResource", {"resourceArn": LOGS_ARN}) in calls
        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.type == "TIMESERIES"
        assert logs.collection_endpoint == LOGS_ENDPOINT
        assert logs.dashboard_endpoint == LOGS_DASHBOARD
        assert logs.tags == [{"key": "env", "value": "prod"}]

    def test_network_policies_are_matched_to_collections(self):
        calls = []

        opensearchserverless = build_service(
            policies={
                "public-logs": network_policy(True, "collection/logs-*"),
                "private-vectors": network_policy(False, "collection/vectors"),
                "private-other": network_policy(False, "collection/other"),
            },
            calls=calls,
        )

        assert ("ListSecurityPolicies", {"type": "network"}) in calls
        assert sorted(
            parameters["name"]
            for operation, parameters in calls
            if operation == "GetSecurityPolicy"
        ) == ["private-other", "private-vectors", "public-logs"]

        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.network_policies_read is True
        assert logs.network_policies == ["public-logs"]
        assert logs.public_network_rules == [
            NetworkPolicyRule(
                policy_name="public-logs",
                resource_type="collection",
                resources=["collection/logs-*"],
                allow_from_public=True,
            ),
            NetworkPolicyRule(
                policy_name="public-logs",
                resource_type="dashboard",
                resources=["collection/logs-*"],
                allow_from_public=True,
            ),
        ]

        vectors = opensearchserverless.collections[VECTORS_ARN]
        assert vectors.network_policies_read is True
        assert vectors.network_policies == ["private-vectors"]
        assert vectors.public_network_rules == []

    def test_no_network_policies(self):
        opensearchserverless = build_service()

        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.network_policies_read is True
        assert logs.network_policies == []
        assert logs.public_network_rules == []

    def test_public_dashboard_only(self):
        opensearchserverless = build_service(
            policies={
                "mixed": network_policy(
                    False, "collection/logs-prod", types=["collection"]
                )
                + network_policy(True, "collection/logs-prod", types=["dashboard"])
            }
        )

        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.network_policies == ["mixed"]
        assert [rule.resource_type for rule in logs.public_network_rules] == [
            "dashboard"
        ]

    def test_policy_document_returned_as_a_string(self):
        opensearchserverless = build_service(
            policies={
                "public-logs": dumps(network_policy(True, "collection/logs-prod"))
            }
        )

        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.network_policies_read is True
        assert len(logs.public_network_rules) == 2

    def test_list_collections_fails(self):
        opensearchserverless = build_service(failing=("ListCollections",))

        assert opensearchserverless.collections == {}

    def test_batch_get_collection_fails(self):
        opensearchserverless = build_service(failing=("BatchGetCollection",))

        # The collection is kept; only its type and endpoints are unknown.
        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.type is None
        assert logs.collection_endpoint is None
        assert logs.dashboard_endpoint is None
        assert logs.network_policies_read is True

    def test_list_security_policies_fails(self):
        opensearchserverless = build_service(
            policies={"public-logs": network_policy(True, "collection/logs-*")},
            failing=("ListSecurityPolicies",),
        )

        # No policy was read: the collections are kept and marked as unread.
        for collection in opensearchserverless.collections.values():
            assert collection.network_policies_read is False
            assert collection.network_policies == []
            assert collection.public_network_rules == []

    def test_get_security_policy_fails_for_one_policy(self):
        opensearchserverless = build_service(
            policies={
                "public-logs": network_policy(True, "collection/logs-*"),
                "unreadable": network_policy(True, "collection/vectors"),
            },
            failing=(("GetSecurityPolicy", "unreadable"),),
        )

        # The public rule that was read is still attached to its collection.
        logs = opensearchserverless.collections[LOGS_ARN]
        assert logs.network_policies_read is False
        assert [rule.policy_name for rule in logs.public_network_rules] == [
            "public-logs",
            "public-logs",
        ]
        # Nothing public was read for the other one, and that proves nothing.
        vectors = opensearchserverless.collections[VECTORS_ARN]
        assert vectors.network_policies_read is False
        assert vectors.public_network_rules == []

    def test_network_policy_in_an_unexpected_shape(self):
        opensearchserverless = build_service(
            policies={"odd": {"Rules": [], "AllowFromPublic": True}}
        )

        for collection in opensearchserverless.collections.values():
            assert collection.network_policies_read is False

    def test_list_tags_for_resource_fails(self):
        opensearchserverless = build_service(failing=("ListTagsForResource",))

        assert opensearchserverless.collections[LOGS_ARN].tags == []


class Test_parse_network_policy:
    def test_blocks_are_flattened_into_rules(self):
        policy = network_policy(
            False, "collection/a", "collection/b*", types=["collection"]
        ) + network_policy(True, "collection/c", types=["dashboard"])

        assert parse_network_policy("policy", policy) == [
            NetworkPolicyRule(
                policy_name="policy",
                resource_type="collection",
                resources=["collection/a", "collection/b*"],
                allow_from_public=False,
            ),
            NetworkPolicyRule(
                policy_name="policy",
                resource_type="dashboard",
                resources=["collection/c"],
                allow_from_public=True,
            ),
        ]

    def test_json_string(self):
        rules = parse_network_policy(
            "policy", dumps(network_policy(True, "collection/a", types=["collection"]))
        )

        assert len(rules) == 1
        assert rules[0].allow_from_public is True

    @pytest.mark.parametrize(
        "policy",
        [
            {"Rules": [], "AllowFromPublic": True},
            ["not a block"],
            [{"Rules": []}],
            [{"Rules": [], "AllowFromPublic": "true"}],
            [{"Rules": "collection/a", "AllowFromPublic": True}],
            [{"Rules": ["collection/a"], "AllowFromPublic": True}],
            [
                {
                    "Rules": [{"ResourceType": "index", "Resource": ["collection/a"]}],
                    "AllowFromPublic": True,
                }
            ],
            [
                {
                    "Rules": [
                        {"ResourceType": "collection", "Resource": "collection/a"}
                    ],
                    "AllowFromPublic": True,
                }
            ],
            [
                {
                    "Rules": [
                        {"ResourceType": "collection", "Resource": ["index/a/b"]}
                    ],
                    "AllowFromPublic": True,
                }
            ],
        ],
    )
    def test_unexpected_shape_is_rejected(self, policy):
        # A document this parser does not understand is never read as "no
        # public rule": the caller treats the policy as unread.
        with pytest.raises(ValueError):
            parse_network_policy("policy", policy)


class Test_resource_matches:
    def test_exact_name(self):
        assert resource_matches("collection/logs-prod", "logs-prod")
        assert not resource_matches("collection/logs-prod", "logs-prod-2")
        assert not resource_matches("collection/logs", "logs-prod")

    def test_wildcard(self):
        assert resource_matches("collection/logs-*", "logs-prod")
        assert resource_matches("collection/*", "logs-prod")
        assert resource_matches("collection/*-prod", "logs-prod")
        assert not resource_matches("collection/logs-*", "vectors")

    def test_name_is_matched_literally(self):
        assert not resource_matches("collection/logs.prod", "logs-prod")
        assert not resource_matches("collection/logs-pro[d]", "logs-prod")
