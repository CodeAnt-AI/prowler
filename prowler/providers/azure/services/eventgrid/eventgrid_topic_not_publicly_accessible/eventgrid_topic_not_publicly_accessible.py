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


class eventgrid_topic_not_publicly_accessible(Check):
    """Event Grid topic does not accept traffic from any internet address."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate the network exposure of every Event Grid topic.

        PASS when public network access is closed, or when inbound IP rules
        limit it and do not, together, cover every address. An unset
        `publicNetworkAccess` never passes on its own: the topic is public
        until it is turned off.

        Returns:
            One finding per topic.
        """
        findings = []
        for subscription_name, topics in eventgrid_client.topics.items():
            for topic in topics.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=topic)
                report.subscription = subscription_name
                prefix = f"Event Grid topic {topic.name} from subscription {subscription_name}"
                read = f"publicNetworkAccess is {shown(topic.public_network_access)}"

                if is_public_network_access_closed(topic.public_network_access):
                    report.status = "PASS"
                    report.status_extended = f"{prefix} {closed_public_network_access_text(topic.public_network_access)}."
                elif not topic.inbound_ip_rules:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and it has no inbound IP rules."
                elif cover_every_address(topic.inbound_ip_rules):
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and its {len(topic.inbound_ip_rules)} inbound IP rule(s) together cover every address."
                else:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} restricts public network access to selected addresses: {read} and it has {len(topic.inbound_ip_rules)} inbound IP rule(s) that do not cover every address."

                findings.append(report)
        return findings
