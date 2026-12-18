from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.eventgrid.eventgrid_client import (
    eventgrid_client,
)


class eventgrid_domain_local_auth_disabled(Check):
    """Event Grid domain has local (access key and SAS) authentication disabled."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate local authentication on every Event Grid domain.

        PASS only when `disableLocalAuth` was read as true. A domain that does
        not set it accepts access keys and SAS tokens.

        Returns:
            One finding per domain.
        """
        findings = []
        for subscription_name, domains in eventgrid_client.domains.items():
            for domain in domains.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=domain)
                report.subscription = subscription_name
                prefix = f"Event Grid domain {domain.name} from subscription {subscription_name}"
                if domain.disable_local_auth is True:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} has local (access key and SAS) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts local (access key and SAS) authentication: disableLocalAuth is {shown(domain.disable_local_auth)}."
                findings.append(report)
        return findings
