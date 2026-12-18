from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.aiservices.aiservices_client import (
    aiservices_client,
)


class aiservices_account_local_auth_disabled(Check):
    """AI services account has local (API key) authentication disabled."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate local authentication on every AI services account.

        PASS only when `disableLocalAuth` was read as true. An account that
        does not set it accepts API keys.

        Returns:
            One finding per account.
        """
        findings = []
        for subscription_name, accounts in aiservices_client.accounts.items():
            for account in accounts.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=account)
                report.subscription = subscription_name
                prefix = f"AI services account {account.name} (kind {account.kind}) from subscription {subscription_name}"
                if account.disable_local_auth is True:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} has local (API key) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} allows local (API key) authentication: disableLocalAuth is {shown(account.disable_local_auth)}."
                findings.append(report)
        return findings
