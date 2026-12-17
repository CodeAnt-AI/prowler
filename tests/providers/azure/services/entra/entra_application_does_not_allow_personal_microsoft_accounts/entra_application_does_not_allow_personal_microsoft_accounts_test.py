from unittest import mock

from tests.providers.azure.azure_fixtures import DOMAIN, set_mocked_azure_provider

CHECK_PATH = "prowler.providers.azure.services.entra.entra_application_does_not_allow_personal_microsoft_accounts.entra_application_does_not_allow_personal_microsoft_accounts"


def run_check(sign_in_audiences):
    from prowler.providers.azure.services.entra.entra_service import Application

    applications = {
        DOMAIN: {
            str(index): Application(
                id=str(index),
                app_id=f"app-{index}",
                name=f"app-{index}",
                sign_in_audience=audience,
            )
            for index, audience in enumerate(sign_in_audiences)
        }
    }

    entra_client = mock.MagicMock()
    entra_client.applications = applications

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        mock.patch(f"{CHECK_PATH}.entra_client", new=entra_client),
    ):
        from prowler.providers.azure.services.entra.entra_application_does_not_allow_personal_microsoft_accounts.entra_application_does_not_allow_personal_microsoft_accounts import (
            entra_application_does_not_allow_personal_microsoft_accounts,
        )

        return entra_application_does_not_allow_personal_microsoft_accounts().execute()


class Test_entra_application_does_not_allow_personal_microsoft_accounts:
    def test_no_applications(self):
        assert run_check([]) == []

    def test_single_tenant_application(self):
        result = run_check(["AzureADMyOrg"])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].subscription == f"Tenant: {DOMAIN}"

    def test_multi_tenant_application_passes(self):
        result = run_check(["AzureADMultipleOrgs"])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_personal_and_organizational_accounts(self):
        result = run_check(["AzureADandPersonalMicrosoftAccount"])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "personal Microsoft account" in result[0].status_extended

    def test_personal_accounts_only(self):
        result = run_check(["PersonalMicrosoftAccount"])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_one_finding_per_application(self):
        result = run_check(["AzureADMyOrg", "AzureADandPersonalMicrosoftAccount"])

        assert [report.status for report in result] == ["PASS", "FAIL"]

    def test_application_without_a_sign_in_audience_is_not_passed(self):
        # Graph omits signInAudience for some registrations. The audience is
        # what this check judges, so an app that reports none has not been
        # assessed and must not read as organizational-only.
        result = run_check([""])

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "does not report a sign-in audience" in result[0].status_extended
