import os
import dotenv


dotenv.load_dotenv(dotenv_path=os.getenv(".env"))


class SecretVars:
    MCP_URL = os.getenv('MCP_URL')
    HOST = os.getenv('HOST')
    PORT = os.getenv('PORT')
    CAFILE = os.getenv('CAFILE')
    SSL_KEYFILE = os.getenv('SSL_KEYFILE')
    SSL_CERTFILE = os.getenv('SSL_CERTFILE')