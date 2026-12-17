from prowler.providers.common.provider import Provider
from prowler.providers.gcp.services.iam.iam_service import OrgPolicy

orgpolicy_client = OrgPolicy(Provider.get_global_provider())
