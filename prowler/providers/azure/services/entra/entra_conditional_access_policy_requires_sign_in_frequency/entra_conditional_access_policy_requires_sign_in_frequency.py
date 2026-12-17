from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.entra.entra_client import entra_client

DEFAULT_MAX_SIGN_IN_FREQUENCY_HOURS = 24


def _configured_maximum():
    """The threshold from audit config, ignoring a malformed value.

    A custom config can set this to null or to a quoted string, and comparing
    an int against either raises TypeError, which would abort the check on the
    first tenant rather than just mis-reading one setting.
    """
    configured = entra_client.audit_config.get(
        "max_sign_in_frequency_hours", DEFAULT_MAX_SIGN_IN_FREQUENCY_HOURS
    )

    try:
        return int(configured)
    except (TypeError, ValueError):
        return DEFAULT_MAX_SIGN_IN_FREQUENCY_HOURS


class entra_conditional_access_policy_requires_sign_in_frequency(Check):
    def execute(self) -> Check_Report_Azure:
        findings = []
        maximum_hours = _configured_maximum()

        for tenant_domain, policies in entra_client.conditional_access_policy.items():
            bounding_policy = None

            for policy in policies.values():
                # Matched exactly: the third state is
                # enabledForReportingButNotEnforced, which reports what a policy
                # would do without ending any session, so a bound set there is
                # not in force.
                if policy.state != "enabled":
                    continue

                # A policy bounds the tenant only if it reaches every user and
                # every cloud app. One scoped to a single user or application
                # leaves every other session unbounded, so counting it would
                # pass the tenant on the strength of one exception. "All" is the
                # idiom the other conditional access checks match on.
                if "All" not in policy.users.get(
                    "include", []
                ) or "All" not in policy.target_resources.get("include", []):
                    continue

                hours = policy.sign_in_frequency.hours()

                if hours is not None and hours <= maximum_hours:
                    bounding_policy = policy
                    break

            report = Check_Report_Azure(
                metadata=self.metadata(), resource=bounding_policy or {}
            )
            report.subscription = f"Tenant: {tenant_domain}"

            if bounding_policy:
                report.status = "PASS"
                report.status_extended = (
                    f"Conditional access policy {bounding_policy.name} requires "
                    f"re-authentication of all users at least every "
                    f"{maximum_hours} hours."
                )
            else:
                report.resource_name = tenant_domain
                report.resource_id = entra_client.tenant_ids[0]
                report.status = "FAIL"
                report.status_extended = (
                    f"Tenant {tenant_domain} has no enabled conditional access policy "
                    f"requiring re-authentication at least every {maximum_hours} hours."
                )

            findings.append(report)

        return findings
