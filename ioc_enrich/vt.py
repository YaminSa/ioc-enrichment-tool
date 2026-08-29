import os
import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"

def query_virustotal(indicator: str, ioc_type: str) -> dict:
    headers = {"x-apikey": VT_API_KEY}

    if ioc_type == "ip":
        url = f"{BASE_URL}/ip_addresses/{indicator}"
    elif ioc_type == "domain":
        url = f"{BASE_URL}/domains/{indicator}"
    elif ioc_type.startswith("hash"):
        url = f"{BASE_URL}/files/{indicator}"
    else:
        return {"error": "unsupported indicator type for VirusTotal"}

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except requests.exceptions.RequestException as e:
        return {"error": f"VirusTotal connection failed: {e}"}

    if response.status_code != 200:
        return {"error": f"VirusTotal request failed: {response.status_code}"}

    data = response.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]

    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
    }