from unittest import mock

from tests.providers.azure.azure_fixtures import (
    DOMAIN,
    TENANT_IDS,
    set_mocked_azure_provider,
)

CHECK_PATH = "prowler.providers.azure.services.entra.entra_conditional_access_policy_requires_sign_in_frequency.entra_conditional_access_policy_requires_sign_in_frequency"


def policy(
    name,
    state="enabled",
    is_enabled=True,
    frequency_interval="timeBased",
    value=24,
    frequency_type="hours",
    included_users=None,
    included_resources=None,
):
    from prowler.providers.azure.services.entra.entra_service import (
        ConditionalAccessPolicy,
        SignInFrequency,
    )

    return ConditionalAccessPolicy(
        id=name,
        name=name,
        state=state,
        users={
            "include": ["All"] if included_users is None else included_users,
            "exclude": [],
        },
        target_resources={
            "include": ["All"] if included_resources is None else included_resources,
            "exclude": [],
        },
        access_controls={"grant": [], "block": []},
        sign_in_frequency=SignInFrequency(
            is_enabled=is_enabled,
            frequency_interval=frequency_interval,
            value=value,
            type=frequency_type,
        ),
    )


def run_check(policies, audit_config=None):
    entra_client = mock.MagicMock()
    entra_client.conditional_access_policy = (
        {DOMAIN: {item.id: item for item in policies}} if policies is not None else {}
    )
    entra_client.tenant_ids = TENANT_IDS
    entra_client.audit_config = audit_config if audit_config is not None else {}

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        mock.patch(f"{CHECK_PATH}.entra_client", new=entra_client),
    ):
        from prowler.providers.azure.services.entra.entra_conditional_access_policy_requires_sign_in_frequency.entra_conditional_access_policy_requires_sign_in_frequency import (
            entra_conditional_access_policy_requires_sign_in_frequency,
        )

        return entra_conditional_access_policy_requires_sign_in_frequency().execute()


class Test_entra_conditional_access_policy_requires_sign_in_frequency:
    def test_no_tenants(self):
        assert run_check(None) == []

    def test_tenant_without_policies(self):
        result = run_check([])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_name == DOMAIN
        assert result[0].resource_id == TENANT_IDS[0]

    def test_policy_within_the_default_threshold(self):
        result = run_check([policy("daily", value=12)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "daily" in result[0].status_extended

    def test_policy_beyond_the_default_threshold(self):
        result = run_check([policy("weekly", value=7, frequency_type="days")])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_days_are_converted_to_hours(self):
        result = run_check([policy("one-day", value=1, frequency_type="days")])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_every_time_policy_passes(self):
        result = run_check(
            [
                policy(
                    "every-time",
                    frequency_interval="everyTime",
                    value=None,
                    frequency_type="",
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_policy_with_the_control_disabled(self):
        result = run_check([policy("unset", is_enabled=False)])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_report_only_policy_does_not_count(self):
        result = run_check(
            [policy("report-only", state="enabledForReportingButNotEnforced")]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_disabled_policy_does_not_count(self):
        result = run_check([policy("off", state="disabled")])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_configured_threshold_is_honoured(self):
        result = run_check(
            [policy("weekly", value=7, frequency_type="days")],
            audit_config={"max_sign_in_frequency_hours": 200},
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_malformed_threshold_falls_back_to_the_default(self):
        result = run_check(
            [policy("daily", value=12)],
            audit_config={"max_sign_in_frequency_hours": None},
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_one_bounding_policy_among_several_passes_the_tenant(self):
        result = run_check(
            [
                policy("mfa-only", is_enabled=False),
                policy("daily", value=8),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "daily" in result[0].status_extended

    def test_policy_scoped_to_one_user_does_not_bound_the_tenant(self):
        # A policy that reaches a single user leaves every other session
        # unbounded, so the tenant has no bound at all.
        result = run_check([policy("one-user", included_users=["user-id"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_name == DOMAIN

    def test_policy_scoped_to_one_application_does_not_bound_the_tenant(self):
        result = run_check([policy("one-app", included_resources=["app-id"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_tenant_wide_policy_alongside_a_scoped_one_passes(self):
        result = run_check(
            [
                policy("one-user", included_users=["user-id"]),
                policy("everyone"),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "everyone" in result[0].status_extended
