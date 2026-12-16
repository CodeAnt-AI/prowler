from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.entra.entra_client import entra_client


def _unbounded_credentials(application):
    """Credentials that do not pin which external workload may use them.

    A credential is bound either by an exact subject or, for a flexible
    credential, by a claims-matching expression. One with neither lets any
    workload the issuer will vouch for sign in as the application, and an
    expression containing a wildcard does the same for a whole namespace.
    """
    unbounded = []

    for credential in application.federated_identity_credentials:
        expression = credential.claims_matching_expression

        if credential.subject.strip():
            continue

        if expression.strip() and "*" not in expression:
            continue

        unbounded.append(credential)

    return unbounded


class entra_application_federated_credential_subject_restricted(Check):
    def execute(self) -> Check_Report_Azure:
        findings = []

        for tenant_domain, applications in entra_client.applications.items():
            for application in applications.values():
                if not application.federated_identity_credentials:
                    continue

                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=application
                )
                report.subscription = f"Tenant: {tenant_domain}"
                unbounded = _unbounded_credentials(application)

                if unbounded:
                    report.status = "FAIL"
                    report.status_extended = (
                        f"Application {application.name} has federated credential(s) "
                        f"{', '.join(sorted(credential.name for credential in unbounded))} "
                        f"that do not restrict which external workload may sign in as it."
                    )
                else:
                    report.status = "PASS"
                    report.status_extended = (
                        f"Application {application.name} restricts every federated "
                        f"credential to a specific external workload."
                    )

                findings.append(report)

        return findings
