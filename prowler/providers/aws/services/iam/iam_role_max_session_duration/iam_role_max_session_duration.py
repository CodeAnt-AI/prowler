from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client

DEFAULT_MAX_SESSION_DURATION_SECONDS = 3600


class iam_role_max_session_duration(Check):
    def execute(self) -> Check_Report_AWS:
        findings = []
        maximum_seconds = iam_client.audit_config.get(
            "max_role_session_duration_seconds", DEFAULT_MAX_SESSION_DURATION_SECONDS
        )

        for role in iam_client.roles or []:
            # Service-linked roles are managed by AWS and their maximum session
            # duration cannot be changed by the account.
            if "aws-service-role" in role.arn:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=role)
            report.region = iam_client.region

            if role.max_session_duration > maximum_seconds:
                report.status = "FAIL"
                report.status_extended = (
                    f"IAM Role {role.name} allows sessions of up to "
                    f"{role.max_session_duration} seconds, longer than the maximum of "
                    f"{maximum_seconds} seconds."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"IAM Role {role.name} limits sessions to "
                    f"{role.max_session_duration} seconds."
                )

            findings.append(report)

        return findings
