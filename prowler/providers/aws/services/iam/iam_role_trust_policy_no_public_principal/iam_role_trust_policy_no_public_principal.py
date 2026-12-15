from fnmatch import fnmatch

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client
from prowler.providers.aws.services.iam.lib.policy import is_policy_public

# Service-linked roles live under this path and the account cannot edit them.
# Matching the path rather than the bare name avoids skipping a customer role
# merely called something like "aws-service-role-mirror".
SERVICE_LINKED_ROLE_PATH = "/aws-service-role/"

# The action this check cares about. A statement's Action is itself the glob
# ("sts:Assume*", "sts:*", "*" all grant it), so the policy value is matched as
# the pattern and this as the subject.
ASSUME_ROLE_ACTION = "sts:assumerole"
CANONICAL_ASSUME_ROLE_ACTION = "sts:AssumeRole"


def _canonical_action(action):
    """The action, rewritten to the canonical spelling when it grants assume-role.

    is_policy_public matches not_allowed_actions by exact, case-sensitive
    string, so "sts:Assume*" or "STS:AssumeRole" would otherwise slip past
    while granting exactly what this check looks for.
    """
    if isinstance(action, str) and fnmatch(ASSUME_ROLE_ACTION, action.lower()):
        return CANONICAL_ASSUME_ROLE_ACTION

    return action


def _normalized_policy(policy):
    """The policy with Statement as a list and assume-role actions canonicalized.

    IAM accepts a single statement as a bare object, and is_policy_public
    iterates Statement directly, so the dict form makes it index a string key
    and raise TypeError - aborting the check for every remaining role.
    """
    statements = (policy or {}).get("Statement")

    if isinstance(statements, dict):
        statements = [statements]

    # A Statement that is neither object nor array is malformed; hand back an
    # empty one rather than letting is_policy_public index it and raise.
    if not isinstance(statements, list):
        return {**(policy or {}), "Statement": []}

    normalized = []
    for statement in statements:
        action = statement.get("Action") if isinstance(statement, dict) else None

        if isinstance(action, str):
            statement = {**statement, "Action": _canonical_action(action)}
        elif isinstance(action, list):
            statement = {
                **statement,
                "Action": [_canonical_action(item) for item in action],
            }

        normalized.append(statement)

    return {**policy, "Statement": normalized}


class iam_role_trust_policy_no_public_principal(Check):
    def execute(self) -> Check_Report_AWS:
        findings = []

        for role in iam_client.roles or []:
            if SERVICE_LINKED_ROLE_PATH in role.arn:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=role)
            report.region = iam_client.region

            # Cross-account trust is allowed here on purpose: a named external
            # account is reported by iam_role_cross_account_trust_requires_external_id,
            # while this check is only about wildcard ("*") principals.
            if is_policy_public(
                _normalized_policy(role.assume_role_policy),
                iam_client.audited_account,
                not_allowed_actions=[CANONICAL_ASSUME_ROLE_ACTION],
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
