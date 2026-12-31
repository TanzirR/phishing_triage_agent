"""Step 2: ask VirusTotal what it already knows about a link.

This only looks up existing reports. It never opens the link or submits it.
"""
import base64
import json
import os
import sys
import urllib.error
import urllib.request
from dotenv import load_dotenv

load_dotenv()

API = "https://www.virustotal.com/api/v3/urls/"


def check_url(url):
    key = os.environ.get("VT_API_KEY")
    if not key:
        sys.exit("VT_API_KEY is not set. Set it in this terminal, then try again.")

    # VirusTotal identifies a link by its base64 text, without the "=" padding.
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    request = urllib.request.Request(API + url_id, headers={"x-apikey": key})

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.load(response)
    except urllib.error.HTTPError as error:
        meaning = {404: "unknown", 401: "bad_api_key", 429: "rate_limited"}
        return {"url": url, "status": meaning.get(error.code, f"error_{error.code}")}
    except urllib.error.URLError as error:
        return {"url": url, "status": f"connection_error: {error.reason}"}

    stats = data["data"]["attributes"]["last_analysis_stats"]
    return {
        "url": url,
        "status": "found",
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit('Usage: python check_links.py "https://example.com/"')
    print(json.dumps(check_url(sys.argv[1]), indent=2))