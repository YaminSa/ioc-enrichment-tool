from ioc_enrich.detector import detect_ioc_type
from ioc_enrich.vt import query_virustotal
from ioc_enrich.abuseipdb import query_abuseipdb
from ioc_enrich.otx import query_otx

def enrich_indicator(indicator: str) -> dict:
    ioc_type = detect_ioc_type(indicator)

    if ioc_type == "unknown":
        return {"indicator": indicator, "error": "could not determine indicator type"}

    result = {
        "indicator": indicator,
        "type": ioc_type,
    }

    vt_result = query_virustotal(indicator, ioc_type)
    result["virustotal"] = vt_result

    if ioc_type == "ip":
        result["abuseipdb"] = query_abuseipdb(indicator)

    result["otx"] = query_otx(indicator, ioc_type)

    result["verdict"] = _score_verdict(result)

    return result


def _score_verdict(result: dict) -> str:
    score = 0

    vt = result.get("virustotal", {})
    if isinstance(vt, dict) and vt.get("malicious", 0) > 0:
        score += vt["malicious"]

    abuse = result.get("abuseipdb", {})
    if isinstance(abuse, dict) and abuse.get("abuse_confidence_score", 0) >= 50:
        score += 2

    otx = result.get("otx", {})
    if isinstance(otx, dict) and otx.get("pulse_count", 0) > 0:
        score += 2

    if score >= 5:
        return "HIGH confidence: malicious"
    elif score >= 2:
        return "MEDIUM confidence: suspicious"
    else:
        return "LOW confidence: likely benign"