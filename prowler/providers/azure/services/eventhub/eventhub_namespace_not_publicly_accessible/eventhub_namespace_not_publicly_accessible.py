from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import (
    closed_public_network_access_text,
    cover_every_address,
    is_public_network_access_closed,
    shown,
)
from prowler.providers.azure.services.eventhub.eventhub_client import (
    eventhub_client,
)


class eventhub_namespace_not_publicly_accessible(Check):
    """Event Hubs namespace does not accept traffic from any internet address."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate the network exposure of every Event Hubs namespace.

        PASS when public network access is closed, or when the network rule
        set denies by default and lists at least one IP or virtual network
        rule. Azure does not enforce a deny default that has no rules, so that
        case fails like an allow default, as do IP rules that together cover
        every address.

        A namespace with public network access open whose rule set could not
        be read gets no finding: its exposure is unknown. The exception is a
        Basic tier namespace, which fails: that tier has no network rules.

        Returns:
            One finding per namespace whose exposure could be read.
        """
        findings = []
        for subscription_name, namespaces in eventhub_client.namespaces.items():
            for namespace in namespaces.values():
                rule_set = namespace.network_rule_set
                # The namespace and its rule set expose the same setting. The
                # rule set's value is used only when the namespace has none.
                public_network_access = namespace.public_network_access or (
                    rule_set.public_network_access if rule_set else None
                )
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=namespace
                )
                report.subscription = subscription_name
                prefix = f"Event Hubs namespace {namespace.name} from subscription {subscription_name}"
                read = f"publicNetworkAccess is {shown(public_network_access)}"

                if is_public_network_access_closed(public_network_access):
                    report.status = "PASS"
                    report.status_extended = f"{prefix} {closed_public_network_access_text(public_network_access)}."
                elif rule_set is None:
                    # The Basic tier supports neither IP firewall nor virtual
                    # network rules, so nothing can narrow its public endpoint
                    # (https://learn.microsoft.com/en-us/azure/event-hubs/event-hubs-ip-filtering).
                    if (namespace.sku or "").lower() != "basic":
                        continue
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read}, its network rule set could not be read and the Basic tier does not support IP firewall or virtual network rules."
                elif (rule_set.default_action or "").lower() != "deny":
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and networkRuleSets/default has defaultAction {shown(rule_set.default_action)}."
                elif not rule_set.ip_rules and not rule_set.virtual_network_rules:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and networkRuleSets/default has defaultAction Deny with no IP or virtual network rules, which Azure does not enforce."
                elif cover_every_address(rule_set.ip_rules):
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and networkRuleSets/default has defaultAction Deny but its {len(rule_set.ip_rules)} IP rule(s) together cover every address."
                else:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} restricts public network access to selected networks: {read} and networkRuleSets/default has defaultAction Deny with {len(rule_set.ip_rules)} IP rule(s) and {rule_set.virtual_network_rules} virtual network rule(s)."

                findings.append(report)
        return findings
