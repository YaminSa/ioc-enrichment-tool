import os
import requests
from dotenv import load_dotenv

load_dotenv()

OTX_API_KEY = os.getenv("OTX_API_KEY")
BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

def query_otx(indicator: str, ioc_type: str) -> dict:
    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    if ioc_type == "ip":
        url = f"{BASE_URL}/IPv4/{indicator}/general"
    elif ioc_type == "domain":
        url = f"{BASE_URL}/domain/{indicator}/general"
    elif ioc_type.startswith("hash"):
        url = f"{BASE_URL}/file/{indicator}/general"
    else:
        return {"error": "unsupported indicator type for OTX"}

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except requests.exceptions.RequestException as e:
        return {"error": f"OTX connection failed: {e}"}

    if response.status_code != 200:
        return {"error": f"OTX request failed: {response.status_code}"}

    data = response.json()
    pulse_info = data.get("pulse_info", {})

    return {
        "pulse_count": pulse_info.get("count", 0),
        "pulse_names": [p["name"] for p in pulse_info.get("pulses", [])[:5]],
    }