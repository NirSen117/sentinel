"""
Configuration Manager for CIC-MalMem-2022.
Loads settings from config_malmem.yaml and ensures output directories exist.
"""

import os
from pathlib import Path
import yaml

DEFAULT_CONFIG_PATH = Path("config_malmem.yaml")

def load_malmem_config(config_path=DEFAULT_CONFIG_PATH):
    """Load YAML config file and resolve paths relative to repo root."""
    config_file = Path(config_path)
    if not config_file.exists():
        raise FileNotFoundError(f"Configuration file not found at: {config_file.resolve()}")
    
    with open(config_file, "r") as f:
        cfg = yaml.safe_load(f)
        
    # Ensure all configured path directories exist
    paths = cfg.get("paths", {})
    for key, p_str in paths.items():
        p = Path(p_str)
        p.mkdir(parents=True, exist_ok=True)
        
    return cfg
