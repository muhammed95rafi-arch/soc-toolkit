"""
Config Loader
Reads API keys from .env file or environment variables.
Falls back to demo mode if keys are not set.
"""

import os

def _load_env_file():
    """Load .env file from project root into os.environ."""
    env_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env")
    if not os.path.exists(env_path):
        return
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if value and key not in os.environ:
                    os.environ[key] = value

# Load on import
_load_env_file()

def get_vt_key():
    return os.environ.get("VT_API_KEY", "").strip() or None

def get_abuseipdb_key():
    return os.environ.get("ABUSEIPDB_KEY", "").strip() or None

def api_status():
    """Returns dict showing which APIs are configured."""
    return {
        "virustotal": bool(get_vt_key()),
        "abuseipdb": bool(get_abuseipdb_key()),
    }
