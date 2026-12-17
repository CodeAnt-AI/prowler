from unittest import mock

from tests.providers.gcp.gcp_fixtures import GCP_PROJECT_ID, set_mocked_gcp_provider

CHECK_PATH = "prowler.providers.gcp.services.iam.iam_workload_identity_pool_provider_has_attribute_condition.iam_workload_identity_pool_provider_has_attribute_condition"
GITHUB_ISSUER = "https://token.actions.githubusercontent.com"


def run_check(providers):
    """Run the check over providers given as (name, attribute_condition, issuer).

    The models are built inside the patch context because importing iam_service
    pulls in the cloudresourcemanager client, which builds a real API client at
    import time.
    """
    iam_client = mock.MagicMock()
    iam_client.region = "global"

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_gcp_provider(),
        ),
        mock.patch(
            "prowler.providers.gcp.services.cloudresourcemanager.cloudresourcemanager_service.CloudResourceManager",
            new=mock.MagicMock(),
        ),
        mock.patch(
            "prowler.providers.gcp.services.iam.iam_service.IAM",
            new=iam_client,
        ),
        mock.patch(f"{CHECK_PATH}.iam_client", new=iam_client),
    ):
        from prowler.providers.gcp.services.iam.iam_service import (
            WorkloadIdentityPoolProvider,
        )
        from prowler.providers.gcp.services.iam.iam_workload_identity_pool_provider_has_attribute_condition.iam_workload_identity_pool_provider_has_attribute_condition import (
            iam_workload_identity_pool_provider_has_attribute_condition,
        )

        iam_client.workload_identity_pool_providers = [
            WorkloadIdentityPoolProvider(
                name=name,
                full_name=f"projects/{GCP_PROJECT_ID}/locations/global/workloadIdentityPools/ci/providers/{name}",
                pool="ci",
                issuer=issuer,
                attribute_condition=attribute_condition,
                project_id=GCP_PROJECT_ID,
            )
            for name, attribute_condition, issuer in providers
        ]

        return iam_workload_identity_pool_provider_has_attribute_condition().execute()


class Test_iam_workload_identity_pool_provider_has_attribute_condition:
    def test_no_providers(self):
        assert run_check([]) == []

    def test_provider_without_attribute_condition(self):
        result = run_check([("github", "", GITHUB_ISSUER)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "trusts every identity" in result[0].status_extended
        assert GITHUB_ISSUER in result[0].status_extended
        assert result[0].resource_name == "github"
        assert result[0].project_id == GCP_PROJECT_ID

    def test_whitespace_attribute_condition_is_not_a_condition(self):
        result = run_check([("github", "   \n", GITHUB_ISSUER)])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_provider_with_attribute_condition(self):
        result = run_check(
            [("github", "assertion.repository_owner == 'CodeAnt-AI'", GITHUB_ISSUER)]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "restricts which identities" in result[0].status_extended

    def test_one_finding_per_provider(self):
        result = run_check(
            [
                ("github", "", GITHUB_ISSUER),
                ("aws-ci", "attribute.aws_role == 'ci'", "AWS account 111122223333"),
            ]
        )

        assert [report.status for report in result] == ["FAIL", "PASS"]
