from prowler.providers.azure.services.eventgrid.eventgrid_service import EventGrid
from prowler.providers.common.provider import Provider

eventgrid_client = EventGrid(Provider.get_global_provider())
