from unittest import mock

from tests.providers.azure.azure_fixtures import DOMAIN, set_mocked_azure_provider

CHECK_PATH = "prowler.providers.azure.services.entra.entra_application_federated_credential_subject_restricted.entra_application_federated_credential_subject_restricted"


def application(credentials, name="ci-deployer"):
    from prowler.providers.azure.services.entra.entra_service import Application

    return Application(
        id="11111111-1111-1111-1111-111111111111",
        app_id="22222222-2222-2222-2222-222222222222",
        name=name,
        sign_in_audience="AzureADMyOrg",
        federated_identity_credentials=credentials,
    )


def credential(subject="", claims_matching_expression="", name="github"):
    from prowler.providers.azure.services.entra.entra_service import (
        FederatedIdentityCredential,
    )

    return FederatedIdentityCredential(
        id="33333333-3333-3333-3333-333333333333",
        name=name,
        issuer="https://token.actions.githubusercontent.com",
        subject=subject,
        audiences=["api://AzureADTokenExchange"],
        claims_matching_expression=claims_matching_expression,
    )


def run_check(applications):
    entra_client = mock.MagicMock()
    entra_client.applications = applications

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        mock.patch(f"{CHECK_PATH}.entra_client", new=entra_client),
    ):
        from prowler.providers.azure.services.entra.entra_application_federated_credential_subject_restricted.entra_application_federated_credential_subject_restricted import (
            entra_application_federated_credential_subject_restricted,
        )

        return entra_application_federated_credential_subject_restricted().execute()


class Test_entra_application_federated_credential_subject_restricted:
    def test_no_tenants(self):
        assert run_check({}) == []

    def test_application_without_federated_credentials_is_not_reported(self):
        app = application([])

        assert run_check({DOMAIN: {app.id: app}}) == []

    def test_credential_with_exact_subject(self):
        app = application(
            [credential(subject="repo:my-org/my-repo:ref:refs/heads/main")]
        )
        result = run_check({DOMAIN: {app.id: app}})

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].subscription == f"Tenant: {DOMAIN}"

    def test_credential_without_subject_or_expression(self):
        app = application([credential()])
        result = run_check({DOMAIN: {app.id: app}})

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "github" in result[0].status_extended
        assert result[0].resource_name == "ci-deployer"

    def test_credential_with_wildcard_claims_expression(self):
        app = application(
            [
                credential(
                    claims_matching_expression="claims['sub'] matches 'repo:my-org/*'"
                )
            ]
        )
        result = run_check({DOMAIN: {app.id: app}})

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_credential_with_exact_claims_expression(self):
        app = application(
            [
                credential(
                    claims_matching_expression="claims['sub'] eq 'repo:my-org/my-repo:ref:refs/heads/main'"
                )
            ]
        )
        result = run_check({DOMAIN: {app.id: app}})

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_one_unbounded_credential_fails_the_application(self):
        app = application(
            [
                credential(
                    subject="repo:my-org/my-repo:ref:refs/heads/main", name="bound"
                ),
                credential(name="unbound"),
            ]
        )
        result = run_check({DOMAIN: {app.id: app}})

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "unbound" in result[0].status_extended
        assert "bound," not in result[0].status_extended
