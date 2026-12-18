from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import (
    closed_public_network_access_text,
    cover_every_address,
    is_public_network_access_closed,
    shown,
)
from prowler.providers.azure.services.eventgrid.eventgrid_client import (
    eventgrid_client,
)


class eventgrid_domain_not_publicly_accessible(Check):
    """Event Grid domain does not accept traffic from any internet address."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate the network exposure of every Event Grid domain.

        PASS when public network access is closed, or when inbound IP rules
        limit it and do not, together, cover every address. An unset
        `publicNetworkAccess` never passes on its own: the domain is public
        until it is turned off.

        Returns:
            One finding per domain.
        """
        findings = []
        for subscription_name, domains in eventgrid_client.domains.items():
            for domain in domains.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=domain)
                report.subscription = subscription_name
                prefix = f"Event Grid domain {domain.name} from subscription {subscription_name}"
                read = f"publicNetworkAccess is {shown(domain.public_network_access)}"

                if is_public_network_access_closed(domain.public_network_access):
                    report.status = "PASS"
                    report.status_extended = f"{prefix} {closed_public_network_access_text(domain.public_network_access)}."
                elif not domain.inbound_ip_rules:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and it has no inbound IP rules."
                elif cover_every_address(domain.inbound_ip_rules):
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and its {len(domain.inbound_ip_rules)} inbound IP rule(s) together cover every address."
                else:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} restricts public network access to selected addresses: {read} and it has {len(domain.inbound_ip_rules)} inbound IP rule(s) that do not cover every address."

                findings.append(report)
        return findings
