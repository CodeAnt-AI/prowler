from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client
from prowler.providers.aws.services.iam.lib.policy import is_policy_public


class iam_role_trust_policy_no_public_principal(Check):
    def execute(self) -> Check_Report_AWS:
        findings = []

        for role in iam_client.roles or []:
            # Service-linked role trust policies cannot be edited by the account.
            if "aws-service-role" in role.arn:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=role)
            report.region = iam_client.region

            # Cross-account trust is allowed here on purpose: a named external
            # account is reported by iam_role_cross_account_trust_requires_external_id,
            # while this check is only about wildcard ("*") principals.
            if is_policy_public(
                role.assume_role_policy,
                iam_client.audited_account,
                not_allowed_actions=["sts:AssumeRole", "sts:*"],
            ):
                report.status = "FAIL"
                report.status_extended = (
                    f"IAM Role {role.name} trust policy allows any principal to "
                    f"assume it."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"IAM Role {role.name} trust policy does not allow a wildcard "
                    f"principal to assume it."
                )

            findings.append(report)

        return findings
