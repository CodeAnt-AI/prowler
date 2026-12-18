from unittest import mock

from prowler.providers.aws.services.opensearchserverless.opensearchserverless_service import (
    Collection,
    NetworkPolicyRule,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    set_mocked_aws_provider,
)

CHECK = "prowler.providers.aws.services.opensearchserverless.opensearchserverless_collection_not_publicly_accessible.opensearchserverless_collection_not_publicly_accessible"
COLLECTION_ID = "07tjusf2h91cunochc"
COLLECTION_ARN = f"arn:aws:aoss:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:collection/{COLLECTION_ID}"


def public_rule(policy_name: str, resource_type: str) -> NetworkPolicyRule:
    return NetworkPolicyRule(
        policy_name=policy_name,
        resource_type=resource_type,
        resources=["collection/logs-*"],
        allow_from_public=True,
    )


def collection(**network) -> dict:
    return {
        COLLECTION_ARN: Collection(
            id=COLLECTION_ID,
            name="logs-prod",
            arn=COLLECTION_ARN,
            region=AWS_REGION_EU_WEST_1,
            status="ACTIVE",
            type="TIMESERIES",
            collection_endpoint=f"https://{COLLECTION_ID}.{AWS_REGION_EU_WEST_1}.aoss.amazonaws.com",
            dashboard_endpoint=f"https://{COLLECTION_ID}.{AWS_REGION_EU_WEST_1}.aoss.amazonaws.com/_dashboards",
            tags=[{"key": "env", "value": "prod"}],
            **network,
        )
    }


def execute(collections: dict) -> list:
    opensearchserverless_client = mock.MagicMock()
    opensearchserverless_client.collections = collections
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_EU_WEST_1]),
        ),
        # Importing the check builds its service client once. A stand-in for
        # the service class keeps that import from calling AWS.
        mock.patch(
            "prowler.providers.aws.services.opensearchserverless.opensearchserverless_service.OpenSearchServerless",
            new=mock.MagicMock(),
        ),
        mock.patch(
            f"{CHECK}.opensearchserverless_client", new=opensearchserverless_client
        ),
    ):
        from prowler.providers.aws.services.opensearchserverless.opensearchserverless_collection_not_publicly_accessible.opensearchserverless_collection_not_publicly_accessible import (
            opensearchserverless_collection_not_publicly_accessible,
        )

        return opensearchserverless_collection_not_publicly_accessible().execute()


class Test_opensearchserverless_collection_not_publicly_accessible:
    def test_no_collections(self):
        assert execute({}) == []

    def test_matching_network_policy_is_private(self):
        result = execute(
            collection(network_policies=["private-logs"], network_policies_read=True)
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "OpenSearch Serverless collection logs-prod is not publicly accessible: network policy private-logs matches it and no matching rule sets AllowFromPublic to true."
        )
        assert result[0].resource_id == COLLECTION_ID
        assert result[0].resource_arn == COLLECTION_ARN
        assert result[0].region == AWS_REGION_EU_WEST_1
        assert result[0].resource_tags == [{"key": "env", "value": "prod"}]

    def test_no_matching_network_policy(self):
        result = execute(collection(network_policies_read=True))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"OpenSearch Serverless collection logs-prod is not publicly accessible: no network policy in {AWS_REGION_EU_WEST_1} matches it, so none grants it public access."
        )

    def test_network_policy_allows_public_access(self):
        result = execute(
            collection(
                network_policies=["private-logs", "public-logs"],
                public_network_rules=[
                    public_rule("public-logs", "collection"),
                    public_rule("public-logs", "dashboard"),
                ],
                network_policies_read=True,
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "OpenSearch Serverless collection logs-prod is publicly accessible: network policy public-logs sets AllowFromPublic to true for its OpenSearch API and OpenSearch Dashboards endpoint."
        )
        assert result[0].resource_id == COLLECTION_ID
        assert result[0].resource_arn == COLLECTION_ARN
        assert result[0].region == AWS_REGION_EU_WEST_1

    def test_network_policy_allows_public_access_to_dashboards_only(self):
        result = execute(
            collection(
                network_policies=["mixed"],
                public_network_rules=[public_rule("mixed", "dashboard")],
                network_policies_read=True,
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "OpenSearch Serverless collection logs-prod is publicly accessible: network policy mixed sets AllowFromPublic to true for its OpenSearch Dashboards endpoint."
        )

    def test_network_policies_unreadable(self):
        # The region's network policies could not all be read and no public
        # rule was found: the exposure is unknown, so there is no finding.
        assert execute(collection(network_policies_read=False)) == []

    def test_network_policies_partly_unreadable_with_a_public_rule(self):
        # A public rule that was read settles the verdict whatever the
        # unread policies say: public access overrides private access.
        result = execute(
            collection(
                network_policies=["public-logs"],
                public_network_rules=[public_rule("public-logs", "collection")],
                network_policies_read=False,
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "OpenSearch Serverless collection logs-prod is publicly accessible: network policy public-logs sets AllowFromPublic to true for its OpenSearch API endpoint."
        )

    def test_network_policies_unreadable_does_not_hide_other_collections(self):
        other_arn = COLLECTION_ARN.replace(COLLECTION_ID, "1iu5usc406kd4xuqlexs")
        collections = collection(network_policies_read=False)
        collections[other_arn] = Collection(
            id="1iu5usc406kd4xuqlexs",
            name="vectors",
            arn=other_arn,
            region="us-east-1",
            network_policies_read=True,
        )

        result = execute(collections)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_arn == other_arn
