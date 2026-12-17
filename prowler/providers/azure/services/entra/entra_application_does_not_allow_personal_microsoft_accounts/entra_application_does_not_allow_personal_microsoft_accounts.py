from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.entra.entra_client import entra_client

# Audiences that admit accounts no directory administrator controls. The other
# two values, AzureADMyOrg and AzureADMultipleOrgs, stay within organizational
# tenants, so a multi-tenant business application is not reported here.
PERSONAL_ACCOUNT_AUDIENCES = {
    "azureadandpersonalmicrosoftaccount",
    "personalmicrosoftaccount",
}


class entra_application_does_not_allow_personal_microsoft_accounts(Check):
    def execute(self) -> Check_Report_Azure:
        findings = []

        for tenant_domain, applications in entra_client.applications.items():
            for application in applications.values():
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=application
                )
                report.subscription = f"Tenant: {tenant_domain}"

                audience = (application.sign_in_audience or "").lower()

                if not audience:
                    # The audience is the whole of what this check judges, so
                    # without it the registration has not been assessed. Graph
                    # omits signInAudience for some registrations, and calling
                    # those organizational-only would report an app nobody
                    # examined as safe.
                    report.status = "MANUAL"
                    report.status_extended = (
                        f"Application {application.name} does not report a sign-in "
                        f"audience; confirm which accounts it admits."
                    )
                elif audience in PERSONAL_ACCOUNT_AUDIENCES:
                    report.status = "FAIL"
                    report.status_extended = (
                        f"Application {application.name} accepts sign-ins from any "
                        f"personal Microsoft account ({application.sign_in_audience})."
                    )
                else:
                    report.status = "PASS"
                    report.status_extended = (
                        f"Application {application.name} accepts sign-ins only from "
                        f"organizational accounts ({application.sign_in_audience})."
                    )

                findings.append(report)

        return findings
