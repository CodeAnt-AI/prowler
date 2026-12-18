from prowler.providers.azure.services.automation.automation_service import Automation
from prowler.providers.common.provider import Provider

automation_client = Automation(Provider.get_global_provider())
