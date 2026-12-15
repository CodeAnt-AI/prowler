from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client

DEFAULT_MAX_SESSION_DURATION_SECONDS = 3600

# Service-linked roles live under this path and the account cannot edit them.
# Matching the path rather than the bare name avoids skipping a customer role
# merely called something like "aws-service-role-mirror".
SERVICE_LINKED_ROLE_PATH = "/aws-service-role/"


def _configured_maximum():
    """The threshold from audit config, ignoring a malformed value.

    A custom config can set this to null or to a quoted string, and comparing
    an int against either raises TypeError, which would abort the whole check
    on the first role rather than just mis-reading one setting.
    """
    configured = iam_client.audit_config.get(
        "max_role_session_duration_seconds", DEFAULT_MAX_SESSION_DURATION_SECONDS
    )

    try:
        return int(configured)
    except (TypeError, ValueError):
        return DEFAULT_MAX_SESSION_DURATION_SECONDS


class iam_role_max_session_duration(Check):
    def execute(self) -> Check_Report_AWS:
        findings = []
        maximum_seconds = _configured_maximum()

        for role in iam_client.roles or []:
            if SERVICE_LINKED_ROLE_PATH in role.arn:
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
