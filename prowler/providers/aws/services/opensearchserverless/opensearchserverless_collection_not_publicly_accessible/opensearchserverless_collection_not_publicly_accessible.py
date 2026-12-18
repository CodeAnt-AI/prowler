from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.opensearchserverless.opensearchserverless_client import (
    opensearchserverless_client,
)

ENDPOINT_NAMES = {
    "collection": "OpenSearch API",
    "dashboard": "OpenSearch Dashboards",
}


class opensearchserverless_collection_not_publicly_accessible(Check):
    """OpenSearch Serverless collection is not reachable from public networks."""

    def execute(self) -> list[Check_Report_AWS]:
        """Evaluate the network policies that cover every collection.

        FAIL when a network policy rule that matches the collection sets
        `AllowFromPublic` to true; a public rule overrides private ones.
        PASS when every network policy of the region was read and none does.

        A collection in a region whose network policies could not all be read
        gets no finding unless a public rule was found: its exposure is
        unknown.

        Returns:
            One finding per collection whose exposure could be read.
        """
        findings = []
        for collection in opensearchserverless_client.collections.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=collection)
            prefix = f"OpenSearch Serverless collection {collection.name}"

            if collection.public_network_rules:
                policies = ", ".join(
                    sorted(
                        {rule.policy_name for rule in collection.public_network_rules}
                    )
                )
                endpoints = " and ".join(
                    sorted(
                        {
                            ENDPOINT_NAMES.get(rule.resource_type, rule.resource_type)
                            for rule in collection.public_network_rules
                        }
                    )
                )
                report.status = "FAIL"
                report.status_extended = f"{prefix} is publicly accessible: network policy {policies} sets AllowFromPublic to true for its {endpoints} endpoint."
            elif not collection.network_policies_read:
                continue
            elif collection.network_policies:
                report.status = "PASS"
                report.status_extended = f"{prefix} is not publicly accessible: network policy {', '.join(collection.network_policies)} matches it and no matching rule sets AllowFromPublic to true."
            else:
                report.status = "PASS"
                report.status_extended = f"{prefix} is not publicly accessible: no network policy in {collection.region} matches it, so none grants it public access."

            findings.append(report)
        return findings
