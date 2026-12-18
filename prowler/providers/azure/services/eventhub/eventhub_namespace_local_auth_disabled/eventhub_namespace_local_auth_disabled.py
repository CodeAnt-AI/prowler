from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import shown
from prowler.providers.azure.services.eventhub.eventhub_client import (
    eventhub_client,
)


class eventhub_namespace_local_auth_disabled(Check):
    """Event Hubs namespace has local (SAS key) authentication disabled."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate local authentication on every Event Hubs namespace.

        PASS only when `disableLocalAuth` was read as true. A namespace that
        does not set it accepts SAS keys.

        Returns:
            One finding per namespace.
        """
        findings = []
        for subscription_name, namespaces in eventhub_client.namespaces.items():
            for namespace in namespaces.values():
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=namespace
                )
                report.subscription = subscription_name
                prefix = f"Event Hubs namespace {namespace.name} from subscription {subscription_name}"
                if namespace.disable_local_auth is True:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} has local (SAS key) authentication disabled and requires Microsoft Entra ID: disableLocalAuth is true."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts local (SAS key) authentication: disableLocalAuth is {shown(namespace.disable_local_auth)}."
                findings.append(report)
        return findings
