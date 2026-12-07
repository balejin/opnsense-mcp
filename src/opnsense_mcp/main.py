import uvicorn

from mcp.server.transport_security import TransportSecuritySettings
from server import Server
from config import SecretVars

mcp_url = SecretVars.MCP_URL
mcp_host = SecretVars.HOST
mcp_port = int(SecretVars.PORT)
mcp_cafile = SecretVars.CAFILE
mcp_sslkey = SecretVars.SSL_KEYFILE
mcp_sslcert = SecretVars.SSL_CERTFILE

transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                     allowed_hosts=["opnsense-mcp.robles.lan"],
                                     allowed_origins=["https://hermes.robles.lan"])

server = Server(
        url=mcp_url,
        host=mcp_host,
        port=mcp_port,
        cafile=mcp_cafile,
        transport_security=transport_security
    )

mcp = server.mcp


if __name__ == "__main__":
    app = server.main()
    
    uvicorn.run(
        app,
        host=mcp_host,
        port=mcp_port,
        ssl_keyfile=mcp_sslkey,
        ssl_certfile=mcp_sslcert,
        log_config=None,  # Preserve the configuration applied by setup_logging().
    )