from prowler.lib.check.models import Check, Check_Report_GCP
from prowler.providers.gcp.services.iam.iam_service import (
    CREDENTIAL_LIFETIME_CONSTRAINT,
)
from prowler.providers.gcp.services.iam.orgpolicy_client import orgpolicy_client


class iam_sa_credential_lifetime_extension_not_allowed(Check):
    def execute(self) -> Check_Report_GCP:
        findings = []

        for (
            project_id,
            policy,
        ) in orgpolicy_client.credential_lifetime_extensions.items():
            report = Check_Report_GCP(
                metadata=self.metadata(),
                resource=policy,
                resource_id=f"projects/{project_id}/policies/{CREDENTIAL_LIFETIME_CONSTRAINT}",
                resource_name=CREDENTIAL_LIFETIME_CONSTRAINT,
                project_id=project_id,
                location=orgpolicy_client.region,
            )

            if policy.allow_all:
                report.status = "FAIL"
                report.status_extended = (
                    f"Project {project_id} lets every service account issue access "
                    f"tokens valid for up to 12 hours."
                )
            elif policy.allowed_service_accounts:
                report.status = "FAIL"
                report.status_extended = (
                    f"Project {project_id} lets service account(s) "
                    f"{', '.join(sorted(policy.allowed_service_accounts))} issue "
                    f"access tokens valid for up to 12 hours."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Project {project_id} holds every service account to the "
                    f"default 1-hour access token lifetime."
                )

            findings.append(report)

        return findings
