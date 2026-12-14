from mcp.server import MCPServer
import httpx2
import ssl
import logging
import csv
import io
from urllib.parse import quote
from typing import Literal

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
            self.get_ca_info,
            self.get_smart_devices,
            self.get_smart_info,
            self.get_smart_logs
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
        
    
    async def _smart_request(self, api_key: str, secret: str, action: str, payload: dict):
        """POST a read-only SMART request, preserving the API response wrapper."""
        if action not in ("list", "list/1", "info", "logs"):
            raise ValueError("Only read-only SMART actions are supported")
        url = f"{self.url.rstrip('/')}/api/smart/service/{action}"
        async with httpx2.AsyncClient(verify=self.npm_tls, timeout=30.0) as client:
            response = await client.post(url, auth=(api_key, secret), json=payload)
            response.raise_for_status()
            result = response.json()
        if not isinstance(result, dict):
            raise ValueError("Unexpected SMART response: expected a JSON object")
        if "message" in result:
            raise ValueError(f"SMART API error: {result['message']}")
        return result


    async def get_smart_devices(self, api_key: str, secret: str, include_info: bool = False):
        """List SMART devices; include_info also retrieves identifiers and health data. Does not start tests."""
        action = "list/1" if include_info else "list"
        return await self._smart_request(api_key, secret, action, {})


    async def get_smart_info(
        self, api_key: str, secret: str, device: str,
        info_type: Literal["i", "H", "c", "A", "a", "x"] = "x",
        json_output: bool = False,
    ):
        """Read SMART information for a device from get_smart_devices (no /dev/ prefix).

        Types: i=identity, H=health, c=capabilities, A=attributes, a=all,
        x=extended. json_output requests parsed JSON; output may be null.
        Does not start tests. The API's outer output wrapper is preserved.
        """
        if not device or "/" in device or "\\" in device:
            raise ValueError("Use a device name from get_smart_devices without /dev/")
        if info_type not in ("i", "H", "c", "A", "a", "x"):
            raise ValueError("Invalid SMART info type (case-sensitive)")
        payload = {"device": device, "type": info_type}
        if json_output:
            payload["json"] = True
        return await self._smart_request(api_key, secret, "info", payload)


    async def get_smart_logs(
        self, api_key: str, secret: str, device: str,
        log_type: Literal["error", "selftest"] = "selftest",
    ):
        """Read existing SMART error or self-test logs; never starts or aborts a test.

        Use a device name from get_smart_devices, without /dev/.
        Returns the API's outer output wrapper unchanged.
        """
        if not device or "/" in device or "\\" in device:
            raise ValueError("Use a device name from get_smart_devices without /dev/")
        if log_type not in ("error", "selftest"):
            raise ValueError("Invalid SMART log type")
        return await self._smart_request(
            api_key, secret, "logs", {"device": device, "type": log_type}
        )


    def main(self):
        app = self.mcp.streamable_http_app(host=self.host,
                                          transport_security=self.transport_security)
        
        return app