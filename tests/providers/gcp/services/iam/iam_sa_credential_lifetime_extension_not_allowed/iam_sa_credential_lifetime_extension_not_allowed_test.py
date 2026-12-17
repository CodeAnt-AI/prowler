from unittest import mock

from tests.providers.gcp.gcp_fixtures import GCP_PROJECT_ID, set_mocked_gcp_provider

CHECK_PATH = "prowler.providers.gcp.services.iam.iam_sa_credential_lifetime_extension_not_allowed.iam_sa_credential_lifetime_extension_not_allowed"


def run_check(
    allow_all=False, allowed_service_accounts=None, projects=(GCP_PROJECT_ID,)
):
    """Run the check against one effective policy per project.

    The model is built inside the patch context because importing iam_service
    pulls in the cloudresourcemanager client, which builds a real API client at
    import time.
    """
    orgpolicy_client = mock.MagicMock()
    orgpolicy_client.region = "global"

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
            "prowler.providers.gcp.services.iam.iam_service.OrgPolicy",
            new=orgpolicy_client,
        ),
        mock.patch(f"{CHECK_PATH}.orgpolicy_client", new=orgpolicy_client),
    ):
        from prowler.providers.gcp.services.iam.iam_sa_credential_lifetime_extension_not_allowed.iam_sa_credential_lifetime_extension_not_allowed import (
            iam_sa_credential_lifetime_extension_not_allowed,
        )
        from prowler.providers.gcp.services.iam.iam_service import (
            CredentialLifetimeExtension,
        )

        orgpolicy_client.credential_lifetime_extensions = {
            project_id: CredentialLifetimeExtension(
                project_id=project_id,
                allow_all=allow_all,
                allowed_service_accounts=list(allowed_service_accounts or []),
            )
            for project_id in projects
        }

        return iam_sa_credential_lifetime_extension_not_allowed().execute()


class Test_iam_sa_credential_lifetime_extension_not_allowed:
    def test_constraint_unset(self):
        result = run_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "default 1-hour access token lifetime" in result[0].status_extended
        assert result[0].project_id == GCP_PROJECT_ID
        assert (
            result[0].resource_id
            == f"projects/{GCP_PROJECT_ID}/policies/iam.allowServiceAccountCredentialLifetimeExtension"
        )

    def test_allow_all(self):
        result = run_check(allow_all=True)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "every service account" in result[0].status_extended

    def test_named_service_accounts_allowed(self):
        result = run_check(
            allowed_service_accounts=[
                f"serviceAccount:runner@{GCP_PROJECT_ID}.iam.gserviceaccount.com"
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "runner@" in result[0].status_extended

    def test_project_without_a_fetched_policy_is_not_reported(self):
        assert run_check(projects=()) == []
