from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.automation.automation_client import (
    automation_client,
)


class automation_account_not_publicly_accessible(Check):
    """Automation account does not accept traffic from the public internet."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate public network access on every Automation account.

        PASS only when `publicNetworkAccess` was read as false. The property
        is a boolean on this type, and an account that does not set it accepts
        public traffic on its webhook and agent endpoints. Automation accounts
        have no IP rules to narrow that.

        Returns:
            One finding per account.
        """
        findings = []
        for subscription_name, accounts in automation_client.accounts.items():
            for account in accounts.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=account)
                report.subscription = subscription_name
                prefix = f"Automation account {account.name} from subscription {subscription_name}"
                if account.public_network_access is False:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} is not reachable from the public internet: publicNetworkAccess is false."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address on its webhook and agent endpoints: publicNetworkAccess is {shown(account.public_network_access)}."
                findings.append(report)
        return findings
