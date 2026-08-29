import os
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
BASE_URL = "https://api.abuseipdb.com/api/v2/check"

def query_abuseipdb(ip: str) -> dict:
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
    }

    try:
        response = requests.get(BASE_URL, headers=headers, params=params, timeout=10)
    except requests.exceptions.RequestException as e:
        return {"error": f"AbuseIPDB connection failed: {e}"}

    if response.status_code != 200:
        return {"error": f"AbuseIPDB request failed: {response.status_code}"}

    data = response.json()["data"]

    return {
        "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
        "total_reports": data.get("totalReports", 0),
        "country": data.get("countryCode", "unknown"),
        "isp": data.get("isp", "unknown"),
    }