from ipaddress import IPv4Address

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.lib.service.generic_resource import (
    closed_public_network_access_text,
    is_public_network_access_closed,
    shown,
)
from prowler.providers.azure.services.synapse.synapse_client import synapse_client
from prowler.providers.azure.services.synapse.synapse_service import FirewallRule

FIRST_IPV4_ADDRESS = IPv4Address("0.0.0.0")
LAST_IPV4_ADDRESS = IPv4Address("255.255.255.255")


def _admits_every_address(rule: FirewallRule) -> bool:
    """True when the rule spans the whole IPv4 space."""
    return (
        IPv4Address(rule.start_ip_address) == FIRST_IPV4_ADDRESS
        and IPv4Address(rule.end_ip_address) == LAST_IPV4_ADDRESS
    )


def _cover_every_address(rules: list[FirewallRule]) -> bool:
    """True when the rules' ranges, combined, span the whole IPv4 space."""
    # Highest address reached so far by ranges contiguous from 0.0.0.0.
    reached = int(FIRST_IPV4_ADDRESS) - 1
    for start, end in sorted(
        (int(IPv4Address(rule.start_ip_address)), int(IPv4Address(rule.end_ip_address)))
        for rule in rules
    ):
        if start > reached + 1:
            return False
        reached = max(reached, end)
    return reached >= int(LAST_IPV4_ADDRESS)


class synapse_workspace_not_publicly_accessible(Check):
    """Synapse workspace does not accept traffic from any internet address."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate the network exposure of every Synapse workspace.

        PASS when public network access is closed, or when the IP firewall
        rules do not span the whole IPv4 space. FAIL when one rule does, or
        when several do once their ranges are combined.

        The rules are an allow list for every public endpoint of the workspace
        (https://learn.microsoft.com/en-us/azure/synapse-analytics/security/synapse-workspace-ip-firewall),
        managed like Azure SQL server-level rules, where an address outside
        every rule is refused. A workspace without rules therefore passes.

        A workspace with public network access open whose firewall rules could
        not be fully read gets no finding: its exposure is unknown. The service
        keeps no rules from a listing it could not read in full.

        Returns:
            One finding per workspace whose exposure could be read.
        """
        findings = []
        for subscription_name, workspaces in synapse_client.workspaces.items():
            for workspace in workspaces.values():
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=workspace
                )
                report.subscription = subscription_name
                prefix = f"Synapse workspace {workspace.name} from subscription {subscription_name}"
                read = (
                    f"publicNetworkAccess is {shown(workspace.public_network_access)}"
                )
                open_rules = [
                    rule
                    for rule in workspace.firewall_rules
                    if _admits_every_address(rule)
                ]

                if is_public_network_access_closed(workspace.public_network_access):
                    report.status = "PASS"
                    report.status_extended = f"{prefix} {closed_public_network_access_text(workspace.public_network_access)}."
                elif open_rules:
                    rules = ", ".join(
                        f"{rule.name} ({rule.start_ip_address}-{rule.end_ip_address})"
                        for rule in open_rules
                    )
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and IP firewall rule {rules} admits every IPv4 address."
                elif _cover_every_address(workspace.firewall_rules):
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} accepts traffic from any internet address: {read} and its {len(workspace.firewall_rules)} IP firewall rules together admit every IPv4 address."
                elif not workspace.firewall_rules_read:
                    continue
                elif not workspace.firewall_rules:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} admits no public address: {read} but it has no IP firewall rules."
                else:
                    report.status = "PASS"
                    report.status_extended = f"{prefix} restricts public network access to selected addresses: {read} and its {len(workspace.firewall_rules)} IP firewall rule(s) do not admit every IPv4 address."

                findings.append(report)
        return findings
