from pathlib import Path
import logging.config
import logging.handlers
import json


def setup_logging():
    config_path = (
    Path(__file__).resolve().parent
    / "logging_configs"
    / "logging_config.json"
)
    
    with config_path.open(encoding="utf-8") as file:
        config = json.load(file)
        
    for handler in config["handlers"].values():
        if "filename" in handler:
            log_path = (config_path.parent / handler["filename"]).resolve()
            log_path.parent.mkdir(parents=True, exist_ok=True)
            handler["filename"] = str(log_path)

    logging.config.dictConfig(config)
