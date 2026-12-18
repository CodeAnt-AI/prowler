from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.eventgrid.eventgrid_client import (
    eventgrid_client,
)


class eventgrid_topic_local_auth_disabled(Check):
    """Event Grid topic has local (access key and SAS) authentication disabled."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate local authentication on every Event Grid topic.

        PASS only when `disableLocalAuth` was read as true. A topic that does
        not set it accepts access keys and SAS tokens.

        Returns:
            One finding per topic.
        """
        findings = []
        for subscription_name, topics in eventgrid_client.topics.items():
            for topic in topics.values():
                report = Check_Report_Azure(metadata=self.metadata(), resource=topic)
                report.subscription = subscription_name
                prefix = f"Event Grid topic {topic.name} from subscription {subscription_name}"
                if topic.disable_local_auth is True:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} has local (access key and SAS) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts local (access key and SAS) authentication: disableLocalAuth is {shown(topic.disable_local_auth)}."
                findings.append(report)
        return findings
