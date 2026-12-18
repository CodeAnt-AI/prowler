from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.aiservices.aiservices_client import (
    aiservices_client,
)


class aiservices_account_network_acls_default_action_deny(Check):
    """AI services account denies public network access by default."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate the network exposure of every AI services account.

        PASS when public network access is disabled, or when the network ACL
        default action is `Deny` so only selected networks reach the endpoint.
        An unset property never passes: the account accepts every network
        until one of the two is set.

        Returns:
            One finding per account.
        """
        findings = []
        for subscription_name, accounts in aiservices_client.accounts.items():
            for account in accounts.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=account)
                report.subscription = subscription_name
                prefix = f"AI services account {account.name} (kind {account.kind}) from subscription {subscription_name}"
                read = f"publicNetworkAccess is {shown(account.public_network_access)} and networkAcls.defaultAction is {shown(account.network_acls_default_action)}"
                if (account.public_network_access or "").lower() == "disabled":
                    report.status = "PASS"
                    report.status_extended = f"{prefix} has public network access disabled: publicNetworkAccess is {account.public_network_access}."
                elif (account.network_acls_default_action or "").lower() == "deny":
                    report.status = "PASS"
                    report.status_extended = f"{prefix} restricts public network access to selected networks: {read}."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} allows public network access from all networks: {read}."
                findings.append(report)
        return findings
