from unittest import mock

from prowler.providers.gcp.models import GCPProject
from tests.providers.gcp.gcp_fixtures import GCP_PROJECT_ID, set_mocked_gcp_provider

CHECK_PATH = "prowler.providers.gcp.services.iam.iam_project_policy_no_public_principal.iam_project_policy_no_public_principal"


def mocked_client(bindings, projects=None, inspected_project_ids=None):
    from prowler.providers.gcp.services.cloudresourcemanager.cloudresourcemanager_service import (
        Project as InspectedProject,
    )

    cloudresourcemanager_client = mock.MagicMock()
    cloudresourcemanager_client.bindings = bindings
    cloudresourcemanager_client.project_ids = [GCP_PROJECT_ID]
    cloudresourcemanager_client.region = "global"
    # Only projects whose IAM policy was read appear here, which is what the
    # check iterates for its PASS branch.
    cloudresourcemanager_client.cloud_resource_manager_projects = [
        InspectedProject(id=project_id, audit_logging=False)
        for project_id in (
            [GCP_PROJECT_ID] if inspected_project_ids is None else inspected_project_ids
        )
    ]
    cloudresourcemanager_client.projects = (
        {
            GCP_PROJECT_ID: GCPProject(
                id=GCP_PROJECT_ID,
                number="123456789012",
                name="test",
                labels={},
                lifecycle_state="ACTIVE",
            )
        }
        if projects is None
        else projects
    )
    return cloudresourcemanager_client


def run_check(bindings, projects=None, inspected_project_ids=None):
    cloudresourcemanager_client = mocked_client(
        bindings, projects, inspected_project_ids
    )

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_gcp_provider(),
        ),
        mock.patch(
            "prowler.providers.gcp.services.cloudresourcemanager.cloudresourcemanager_service.CloudResourceManager",
            new=cloudresourcemanager_client,
        ),
        mock.patch(
            f"{CHECK_PATH}.cloudresourcemanager_client", new=cloudresourcemanager_client
        ),
    ):
        from prowler.providers.gcp.services.iam.iam_project_policy_no_public_principal.iam_project_policy_no_public_principal import (
            iam_project_policy_no_public_principal,
        )

        return iam_project_policy_no_public_principal().execute()


def binding(role, members):
    from prowler.providers.gcp.services.cloudresourcemanager.cloudresourcemanager_service import (
        Binding,
    )

    return Binding(role=role, members=members, project_id=GCP_PROJECT_ID)


class Test_iam_project_policy_no_public_principal:
    def test_no_bindings(self):
        result = run_check([])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].project_id == GCP_PROJECT_ID

    def test_named_members_only(self):
        result = run_check(
            [
                binding(
                    "roles/viewer",
                    ["user:someone@example.com", "group:team@example.com"],
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "does not grant any role" in result[0].status_extended

    def test_all_users(self):
        result = run_check([binding("roles/editor", ["allUsers"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == "roles/editor"
        assert "allUsers" in result[0].status_extended

    def test_all_authenticated_users(self):
        result = run_check(
            [binding("roles/iam.serviceAccountTokenCreator", ["allAuthenticatedUsers"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "allAuthenticatedUsers" in result[0].status_extended

    def test_one_finding_per_public_binding_and_no_pass_for_that_project(self):
        result = run_check(
            [
                binding("roles/viewer", ["allUsers"]),
                binding("roles/editor", ["allAuthenticatedUsers"]),
                binding("roles/owner", ["user:someone@example.com"]),
            ]
        )

        assert len(result) == 2
        assert {report.status for report in result} == {"FAIL"}
        assert {report.resource_id for report in result} == {
            "roles/viewer",
            "roles/editor",
        }

    def test_non_string_member_does_not_abort_the_check(self):
        # Binding.members is an untyped list; a nested entry must not raise.
        result = run_check(
            [
                binding(
                    "roles/viewer", [["serviceAccount:a@b.iam.gserviceaccount.com"]]
                ),
                binding("roles/editor", ["allUsers"]),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == "roles/editor"

    def test_project_missing_from_the_projects_map_still_reports(self):
        # A project in project_ids but absent from projects must not raise:
        # a check that raises reports nothing for any project.
        result = run_check([], projects={})

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].project_id == GCP_PROJECT_ID
        assert result[0].resource_id == GCP_PROJECT_ID

    def test_both_public_members_on_one_binding(self):
        result = run_check(
            [binding("roles/viewer", ["allUsers", "allAuthenticatedUsers"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "allAuthenticatedUsers, allUsers" in result[0].status_extended

    def test_project_whose_iam_policy_was_not_read_is_not_passed(self):
        # A failed getIamPolicy leaves no bindings, which is indistinguishable
        # from a project that grants nothing public. Such a project is absent
        # from cloud_resource_manager_projects and must go unreported rather
        # than be called clean.
        result = run_check([], inspected_project_ids=[])

        assert result == []
