from prowler.lib.check.models import Check, Check_Report_GCP
from prowler.providers.gcp.services.cloudresourcemanager.cloudresourcemanager_client import (
    cloudresourcemanager_client,
)

# The two members that stand for "anyone". allAuthenticatedUsers is no
# narrower in practice: it admits every Google account on the internet, not
# only accounts in the organization.
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


def _public_members_of(binding):
    """The public members of one binding.

    Binding.members is an untyped list, so a non-string entry would make a set
    intersection raise TypeError and abort the check for every later binding.
    """
    return PUBLIC_MEMBERS.intersection(
        member for member in binding.members if isinstance(member, str)
    )


class iam_project_policy_no_public_principal(Check):
    def execute(self) -> Check_Report_GCP:
        findings = []
        public_projects = set()

        for binding in cloudresourcemanager_client.bindings:
            public_members = _public_members_of(binding)

            if not public_members:
                continue

            public_projects.add(binding.project_id)
            report = Check_Report_GCP(
                metadata=self.metadata(),
                resource=binding,
                resource_id=binding.role,
                resource_name=binding.role,
                project_id=binding.project_id,
                location=cloudresourcemanager_client.region,
            )
            report.status = "FAIL"
            report.status_extended = (
                f"Project {binding.project_id} grants role {binding.role} to "
                f"{', '.join(sorted(public_members))}."
            )
            findings.append(report)

        for project_id in cloudresourcemanager_client.project_ids:
            if project_id in public_projects:
                continue

            # Indexing projects[project_id] would raise KeyError for a project
            # that is in project_ids but missing from the projects map, and a
            # check that raises reports nothing at all - so one absent entry
            # would cost every project its finding, not just this one.
            report = Check_Report_GCP(
                metadata=self.metadata(),
                resource=cloudresourcemanager_client.projects.get(project_id) or {},
                resource_id=project_id,
                project_id=project_id,
                location=cloudresourcemanager_client.region,
            )
            report.status = "PASS"
            report.status_extended = (
                f"Project {project_id} does not grant any role to allUsers or "
                f"allAuthenticatedUsers."
            )
            findings.append(report)

        return findings
