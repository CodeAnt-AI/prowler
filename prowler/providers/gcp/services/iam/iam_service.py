from datetime import datetime

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.gcp.config import DEFAULT_RETRY_ATTEMPTS
from prowler.providers.gcp.gcp_provider import GcpProvider
from prowler.providers.gcp.lib.service.service import GCPService
from prowler.providers.gcp.services.cloudresourcemanager.cloudresourcemanager_client import (
    cloudresourcemanager_client,
)

# Listing a service account here lets it mint access tokens valid for 12 hours
# instead of the 1-hour default; the unset constraint denies every account.
CREDENTIAL_LIFETIME_CONSTRAINT = "iam.allowServiceAccountCredentialLifetimeExtension"


class IAM(GCPService):
    def __init__(self, provider: GcpProvider):
        super().__init__(__class__.__name__, provider)
        self.service_accounts = []
        self.workload_identity_pool_providers = []
        self._get_service_accounts()
        self._get_service_accounts_keys()
        self._get_workload_identity_pool_providers()

    def _get_service_accounts(self):
        for project_id in self.project_ids:
            try:
                request = (
                    self.client.projects()
                    .serviceAccounts()
                    .list(name="projects/" + project_id)
                )
                while request is not None:
                    response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)

                    for account in response.get("accounts", []):
                        self.service_accounts.append(
                            ServiceAccount(
                                name=account["name"],
                                email=account["email"],
                                display_name=account.get("displayName", ""),
                                project_id=project_id,
                                uniqueId=account.get("uniqueId", ""),
                            )
                        )

                    request = (
                        self.client.projects()
                        .serviceAccounts()
                        .list_next(previous_request=request, previous_response=response)
                    )
            except Exception as error:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

    def _get_service_accounts_keys(self):
        try:
            for sa in self.service_accounts:
                request = (
                    self.client.projects()
                    .serviceAccounts()
                    .keys()
                    .list(
                        name="projects/"
                        + sa.project_id
                        + "/serviceAccounts/"
                        + sa.email
                    )
                )
                response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)

                for key in response.get("keys", []):
                    sa.keys.append(
                        Key(
                            name=key["name"].split("/")[-1],
                            origin=key["keyOrigin"],
                            type=key["keyType"],
                            valid_after=datetime.strptime(
                                key["validAfterTime"], "%Y-%m-%dT%H:%M:%SZ"
                            ),
                            valid_before=datetime.strptime(
                                key["validBeforeTime"], "%Y-%m-%dT%H:%M:%SZ"
                            ),
                        )
                    )

        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_workload_identity_pool_providers(self):
        """Every active provider of every active workload identity pool.

        Pools and providers are both soft-deletable: a DELETED pool keeps its
        providers listable for 30 days, and reporting on one would ask the
        tenant to fix a trust that no longer grants anything.
        """
        for project_id in self.project_ids:
            try:
                pools = self.client.projects().locations().workloadIdentityPools()
                request = pools.list(parent=f"projects/{project_id}/locations/global")

                while request is not None:
                    response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)

                    for pool in response.get("workloadIdentityPools", []):
                        if pool.get("state") != "ACTIVE" or pool.get("disabled"):
                            continue

                        self._get_providers_of_pool(project_id, pool["name"])

                    request = pools.list_next(
                        previous_request=request, previous_response=response
                    )
            except Exception as error:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

    def _get_providers_of_pool(self, project_id, pool_name):
        # Handled per pool, as the service does per project: an exception
        # raised here would otherwise reach the caller's handler and take
        # every later pool in the project down with this one.
        try:
            providers = (
                self.client.projects().locations().workloadIdentityPools().providers()
            )
            request = providers.list(parent=pool_name)

            while request is not None:
                response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)

                for provider in response.get("workloadIdentityPoolProviders", []):
                    if provider.get("state") != "ACTIVE" or provider.get("disabled"):
                        continue

                    self.workload_identity_pool_providers.append(
                        WorkloadIdentityPoolProvider(
                            name=provider["name"].split("/")[-1],
                            full_name=provider["name"],
                            pool=pool_name.split("/")[-1],
                            issuer=_issuer_of(provider),
                            attribute_condition=provider.get("attributeCondition", ""),
                            project_id=project_id,
                        )
                    )

                request = providers.list_next(
                    previous_request=request, previous_response=response
                )
        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


def _issuer_of(provider):
    """Who the provider federates, for the finding text.

    A provider carries exactly one of the oidc/aws/saml blocks, so the first
    one present names the external trust.
    """
    if "oidc" in provider:
        return provider["oidc"].get("issuerUri", "an OIDC issuer")

    if "aws" in provider:
        return f"AWS account {provider['aws'].get('accountId', 'unknown')}"

    if "saml" in provider:
        return "a SAML identity provider"

    return "an external identity provider"


class Key(BaseModel):
    name: str
    origin: str
    type: str
    valid_after: datetime
    valid_before: datetime


class ServiceAccount(BaseModel):
    name: str
    email: str
    display_name: str
    keys: list[Key] = []
    project_id: str
    uniqueId: str


class WorkloadIdentityPoolProvider(BaseModel):
    name: str
    full_name: str
    pool: str
    issuer: str
    attribute_condition: str
    project_id: str


class OrgPolicy(GCPService):
    """The effective organization policy for service account credential lifetime.

    Lives in the iam module because the one constraint it reads governs IAM
    credentials, and its checks report under the iam service.
    """

    def __init__(self, provider: GcpProvider):
        super().__init__("orgpolicy", provider, api_version="v2")
        self.credential_lifetime_extensions = {}
        self._get_credential_lifetime_extensions()

    def _get_credential_lifetime_extensions(self):
        for project_id in self.project_ids:
            try:
                response = (
                    self.client.projects()
                    .policies()
                    .getEffectivePolicy(
                        name=f"projects/{project_id}/policies/{CREDENTIAL_LIFETIME_CONSTRAINT}"
                    )
                ).execute(num_retries=DEFAULT_RETRY_ATTEMPTS)

                allowed_service_accounts = []
                allow_all = False

                for rule in response.get("spec", {}).get("rules", []):
                    if rule.get("allowAll"):
                        allow_all = True
                    allowed_service_accounts.extend(
                        rule.get("values", {}).get("allowedValues", [])
                    )

                self.credential_lifetime_extensions[project_id] = (
                    CredentialLifetimeExtension(
                        project_id=project_id,
                        allow_all=allow_all,
                        allowed_service_accounts=allowed_service_accounts,
                    )
                )
            except Exception as error:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class CredentialLifetimeExtension(BaseModel):
    project_id: str
    allow_all: bool = False
    allowed_service_accounts: list[str] = []


class AccessApproval(GCPService):
    def __init__(self, provider: GcpProvider):
        super().__init__(__class__.__name__, provider)
        self.settings = {}
        self._get_settings()

    def _get_settings(self):
        for project_id in self.project_ids:
            try:
                response = (
                    self.client.projects().getAccessApprovalSettings(
                        name=f"projects/{project_id}/accessApprovalSettings"
                    )
                ).execute(num_retries=DEFAULT_RETRY_ATTEMPTS)
                self.settings[project_id] = Setting(
                    name=response["name"],
                    project_id=project_id,
                )

            except Exception as error:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class Setting(BaseModel):
    name: str
    project_id: str


class EssentialContacts(GCPService):
    def __init__(self, provider: GcpProvider):
        super().__init__(__class__.__name__, provider)
        self.organizations = []
        self._get_contacts()

    def _get_contacts(self):
        for org in cloudresourcemanager_client.organizations:
            try:
                contacts = False
                response = (
                    self.client.organizations()
                    .contacts()
                    .list(parent="organizations/" + org.id)
                ).execute(num_retries=DEFAULT_RETRY_ATTEMPTS)
                if len(response.get("contacts", [])) > 0:
                    contacts = True

                self.organizations.append(
                    Organization(
                        name=org.name,
                        id=org.id,
                        contacts=contacts,
                    )
                )
            except Exception as error:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class Organization(BaseModel):
    name: str
    id: str
    contacts: bool
