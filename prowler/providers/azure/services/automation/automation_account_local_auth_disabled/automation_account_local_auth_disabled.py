from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.automation.automation_client import (
    automation_client,
)


class automation_account_local_auth_disabled(Check):
    """Automation account has local (key-based) authentication disabled."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate local authentication on every Automation account.

        PASS only when `disableLocalAuth` was read as true. An account that
        does not set it accepts key-based requests.

        Returns:
            One finding per account.
        """
        findings = []
        for subscription_name, accounts in automation_client.accounts.items():
            for account in accounts.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=account)
                report.subscription = subscription_name
                prefix = f"Automation account {account.name} from subscription {subscription_name}"
                if account.disable_local_auth is True:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} has local (key-based) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts local (key-based) authentication: disableLocalAuth is {shown(account.disable_local_auth)}."
                findings.append(report)
        return findings
