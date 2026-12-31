"""Step 2: combine the email's clues and the link reports into one result."""
import json
import sys

from check_links import check_url
from parse_email import parse


def collect_evidence(path):
    evidence = parse(path)
    evidence["link_reports"] = []
    checked = set()

    for link in evidence["links"]:
        url = link["url"]
        # Skip repeats (to save API lookups) and non-web links such as mailto:
        if url in checked or not url.lower().startswith(("http://", "https://")):
            continue
        checked.add(url)
        evidence["link_reports"].append(check_url(url))

    return evidence


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python triage.py samples/phish_01.eml")
    print(json.dumps(collect_evidence(sys.argv[1]), indent=2))