from mcp.server import MCPServer
import httpx2
import ssl
import logging
import csv
import io
from urllib.parse import quote

import log

log.setup_logging()
logger = logging.getLogger("opnsense")


class Server():
    
    def __init__(self, url: str, host: str, port: int, cafile: str, transport_security):
        self.mcp = MCPServer("opnsense")
        self.url = url
        self.host = host
        self.port = port
        self.cafile = cafile
        self.transport_security = transport_security
        self.npm_tls = ssl.create_default_context(cafile=self.cafile)
        
        for tools in (
            self.get_firewall_rules,
            self.get_calist,
            self.get_ca_info
        ): 
            self.mcp.add_tool(tools)
        
    
    async def get_firewall_rules(self, api_key: str, secret: str):
        """Return the API-managed firewall rules from the CSV export as records. This is not a complete inventory of legacy GUI rules."""
        
        url = f"{self.url}/api/firewall/filter/download_rules"
        auth = (api_key, secret)
        
        try:
            async with httpx2.AsyncClient(verify=self.npm_tls) as client:
                response = await client.get(url, auth=auth)
                response.raise_for_status()
                return list(csv.DictReader(io.StringIO(response.text), delimiter=";"))
        except Exception:
            logger.exception("Error occurred while fetching firewall rules")
            raise
        

    async def get_calist(self, api_key: str, secret: str):
        """Grabs the current CAs from the OPNsense API."""
        
        url = f"{self.url}/api/trust/ca/ca_list"
        auth = (api_key, secret)
        
        try:
            async with httpx2.AsyncClient(verify=self.npm_tls) as client:
                response = await client.get(url, auth=auth)
                response.raise_for_status()
                return response.json()
        except Exception:
            logger.exception("Error occurred while fetching CA list")
            raise
    
    
    async def get_ca_info(self, api_key: str, secret: str, ca_id: str):
        """Return parsed public CA certificate information for a caref from get_calist."""
        
        url = f"{self.url}/api/trust/ca/ca_info/{quote(ca_id, safe='')}"
        auth = (api_key, secret)
        
        try:
            async with httpx2.AsyncClient(verify=self.npm_tls) as client:
                response = await client.get(url, auth=auth)
                response.raise_for_status()
                return response.json()
        except Exception:
            logger.exception("Error occurred while fetching CA information")
            raise
        
    
    def main(self):
        app = self.mcp.streamable_http_app(host=self.host,
                                          transport_security=self.transport_security)
        
        return app