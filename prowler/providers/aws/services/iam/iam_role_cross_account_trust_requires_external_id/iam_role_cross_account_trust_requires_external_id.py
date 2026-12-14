from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client

ASSUME_ROLE_ACTIONS = {"sts:assumerole", "sts:*", "*"}

# Conditions that already bind a cross-account trust to callers the account
# controls, so a missing sts:ExternalId is not exploitable on its own.
MITIGATING_CONDITION_KEYS = {
    "sts:externalid",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:multifactorauthpresent",
}


def _as_list(value):
    if isinstance(value, str):
        return [value]

    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]

    return []


def _as_statements(policy):
    statements = (policy or {}).get("Statement", [])

    if isinstance(statements, dict):
        return [statements]

    return [item for item in statements if isinstance(item, dict)]


def _allows_assume_role(statement):
    return any(
        action.lower() in ASSUME_ROLE_ACTIONS
        for action in _as_list(statement.get("Action"))
    )


def _account_of(principal):
    """Account id an AWS trust principal resolves to, or None when it is a wildcard.

    Accepts both a bare account id ("123456789012") and any IAM principal ARN
    ("arn:aws:iam::123456789012:root", ".../role/Partner").
    """
    if principal.isdigit():
        return principal

    parts = principal.split(":")

    return parts[4] if len(parts) > 4 and parts[4].isdigit() else None


def _external_accounts(statement, audited_account):
    """Concrete accounts other than the audited one that this statement trusts.

    Wildcard principals are deliberately ignored here: a publicly assumable role
    is reported by iam_role_trust_policy_no_public_principal instead.
    """
    principal = statement.get("Principal")

    if not isinstance(principal, dict):
        return []

    accounts = set()

    for entry in _as_list(principal.get("AWS")):
        account = _account_of(entry)

        if account and account != audited_account:
            accounts.add(account)

    return accounts


def _has_mitigating_condition(statement):
    for condition_values in (statement.get("Condition") or {}).values():
        if isinstance(condition_values, dict) and any(
            condition_key.lower() in MITIGATING_CONDITION_KEYS
            for condition_key in condition_values
        ):
            return True

    return False


class iam_role_cross_account_trust_requires_external_id(Check):
    def execute(self) -> Check_Report_AWS:
        findings = []

        for role in iam_client.roles or []:
            # Service-linked role trust policies cannot be edited by the account.
            if "aws-service-role" in role.arn:
                continue

            unprotected_accounts = set()

            for statement in _as_statements(role.assume_role_policy):
                if statement.get("Effect") != "Allow" or not _allows_assume_role(
                    statement
                ):
                    continue

                if _has_mitigating_condition(statement):
                    continue

                unprotected_accounts |= _external_accounts(
                    statement, iam_client.audited_account
                )

            report = Check_Report_AWS(metadata=self.metadata(), resource=role)
            report.region = iam_client.region

            if unprotected_accounts:
                report.status = "FAIL"
                report.status_extended = (
                    f"IAM Role {role.name} can be assumed by external account(s) "
                    f"{', '.join(sorted(unprotected_accounts))} without an sts:ExternalId condition."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"IAM Role {role.name} does not grant external accounts "
                    f"unconditional sts:AssumeRole."
                )

            findings.append(report)

        return findings
