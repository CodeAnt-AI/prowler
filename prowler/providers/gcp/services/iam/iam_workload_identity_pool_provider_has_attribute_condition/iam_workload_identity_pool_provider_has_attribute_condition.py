from prowler.lib.check.models import Check, Check_Report_GCP
from prowler.providers.gcp.services.iam.iam_client import iam_client


class iam_workload_identity_pool_provider_has_attribute_condition(Check):
    def execute(self) -> Check_Report_GCP:
        findings = []

        for provider in iam_client.workload_identity_pool_providers:
            report = Check_Report_GCP(
                metadata=self.metadata(),
                resource=provider,
                resource_id=provider.full_name,
                resource_name=provider.name,
                project_id=provider.project_id,
                location=iam_client.region,
            )

            # A blank condition is the API's own default: every identity the
            # issuer will vouch for can exchange a token for this pool, so any
            # repository, account or subject under that issuer is trusted.
            if not provider.attribute_condition.strip():
                report.status = "FAIL"
                report.status_extended = (
                    f"Workload Identity Pool Provider {provider.name} in pool "
                    f"{provider.pool} trusts every identity from {provider.issuer} "
                    f"because it has no attribute condition."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Workload Identity Pool Provider {provider.name} in pool "
                    f"{provider.pool} restricts which identities from "
                    f"{provider.issuer} it trusts."
                )

            findings.append(report)

        return findings
