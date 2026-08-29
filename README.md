# IOC Enrichment CLI

A Python command-line tool that checks an IP, domain, or file hash against VirusTotal, AbuseIPDB, and AlienVault OTX, then gives you back one combined verdict instead of three separate results to compare yourself.

## Why I built this

During SOC triage, checking one suspicious indicator usually means opening three tabs, pasting the same value into each, and mentally weighing what they all say. This tool does that in one command: it queries all three sources, scores the results, and hands you a plain-English verdict.

## How it works

- **Detect** - regex checks the input to figure out if it's an IP, domain, or hash (`ioc_enrich/detector.py`)
- **Enrich** - queries whichever APIs actually apply (AbuseIPDB only covers IPs, VirusTotal and OTX cover all three)
- **Score** - combines VirusTotal's detection count, AbuseIPDB's abuse confidence score, and OTX's pulse count into one weighted verdict

## Example

```
$ python cli.py 44d88612fea8a8f36de82e1278abb02f
{
  "indicator": "44d88612fea8a8f36de82e1278abb02f",
  "type": "hash_md5",
  "virustotal": {
    "malicious": 65,
    "suspicious": 0,
    "harmless": 0,
    "undetected": 2
  },
  "otx": {
    "pulse_count": 50,
    "pulse_names": ["Loki scan", "Windows Threat Hunting Lab", "..."]
  },
  "verdict": "HIGH confidence: malicious"
}
```

(That's the EICAR test hash, a standard safe test file that AV engines are built to flag, used here just to show the tool correctly catches something bad.)

## Setup

```bash
git clone https://github.com/<your-username>/ioc-enrichment-tool.git
cd ioc-enrichment-tool
python -m venv venv
venv\Scripts\activate      # Windows
pip install -r requirements.txt
cp .env.example .env       # then add your own API keys
```

You'll need free API keys from [VirusTotal](https://www.virustotal.com/gui/join-us), [AbuseIPDB](https://www.abuseipdb.com/register), and [AlienVault OTX](https://otx.alienvault.com/).

## Usage

```bash
python cli.py 8.8.8.8
python cli.py google.com
python cli.py 44d88612fea8a8f36de82e1278abb02f
```

## Built with

Python, `requests`, `python-dotenv`, VirusTotal API v3, AbuseIPDB API v2, AlienVault OTX API

## A few notes on how it's built

- API keys live in `.env`, never hardcoded, and `.gitignore` keeps that file out of git
- Every API call has a timeout and fails cleanly instead of crashing if a connection drops
- The scoring is a simple weighted system, not a black box, you can read exactly what counts toward a verdict in `aggregator.py`

## What I'd add next

- Batch mode, so you can feed it a list of indicators instead of one at a time
- Export results to CSV or JSON for reporting
- Caching, so the same indicator isn't re-queried within a session

## License

MIT
