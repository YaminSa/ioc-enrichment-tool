import re

def detect_ioc_type(indicator: str) -> str:
    indicator = indicator.strip()

    # IPv4: four number groups separated by dots
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", indicator):
        return "ip"

    # Hashes: fixed-length hex strings
    if re.match(r"^[A-Fa-f0-9]{32}$", indicator):
        return "hash_md5"
    if re.match(r"^[A-Fa-f0-9]{40}$", indicator):
        return "hash_sha1"
    if re.match(r"^[A-Fa-f0-9]{64}$", indicator):
        return "hash_sha256"

    # Domain: word.word pattern, ending in a letter-only TLD
    if re.match(r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", indicator):
        return "domain"

    return "unknown"