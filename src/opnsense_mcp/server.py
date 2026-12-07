from mcp.server import MCPServer
import httpx2
import ssl
import logging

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
            self.get_firewall_rules
        ): 
            self.mcp.add_tool(tools)
        
    
    async def get_firewall_rules(self, api_key: str, secret: str):
        """Grabs the current fire wall rules from the OPNsense API."""
        
        url = f"{self.url}/api/firewall/filter/download_rules"
        params = {"key": api_key, 
                  "secret": secret
                }
        
        try:
            async with httpx2.AsyncClient(verify=self.npm_tls) as client:
                response = await client.get(url, json=params)
                response.raise_for_status()
                return response.json()
        except Exception:
            logger.exception("Error occurred while fetching token")
            raise
        
    
    def main(self):
        app = self.mcp.streamble_http_app(host=self.host,
                                          transport_security=self.transport_security)
        
        return app