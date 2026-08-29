import argparse
import json
from ioc_enrich.aggregator import enrich_indicator

def main():
    parser = argparse.ArgumentParser(
        description="Enrich an IP, domain, or hash against VirusTotal, AbuseIPDB, and OTX."
    )
    parser.add_argument("indicator", help="The IP, domain, or hash to look up")
    args = parser.parse_args()

    result = enrich_indicator(args.indicator)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()