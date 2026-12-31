"""Step 1: turn a raw .eml file into structured evidence. Never opens any link."""
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)


class LinkParser(HTMLParser):
    """Collects each link's real address and the text the reader sees."""

    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append({"url": self._href, "shown_as": "".join(self._text).strip()})
            self._href = None


def domain(header):
    address = parseaddr(str(header or ""))[1]
    return address.rpartition("@")[2].lower()


def parse(path):
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    links = []
    for part in msg.walk():
        if part.get_content_type() == "text/plain" and not part.is_attachment():
            links += [{"url": u.rstrip(".,)"), "shown_as": ""} for u in URL_RE.findall(part.get_content())]
        elif part.get_content_type() == "text/html" and not part.is_attachment():
            parser = LinkParser()
            parser.feed(part.get_content())
            links += parser.links
    from_domain = domain(msg["From"])
    reply_to_domain = domain(msg["Reply-To"])

    #if there is a reply-to address, and it's different from the sender's, flag it
    if reply_to_domain and reply_to_domain != from_domain:
        reply_to_mismatch = True
    else:
        reply_to_mismatch = False

    body_part = msg.get_body(preferencelist=("plain", "html"))
    body = body_part.get_content() if body_part else ""
    return {
        "subject": str(msg["Subject"] or ""),
        "from": str(msg["From"] or ""),
        "from_domain": domain(msg["From"]),
        "reply_to_domain": domain(msg["Reply-To"]),
        "reply_to_mismatch": reply_to_mismatch,
        "body": body[:5000],
        "auth_results": str(msg["Authentication-Results"] or ""),
        "links": links,
        "attachments": [a.get_filename() for a in msg.iter_attachments()],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python parse_email.py samples/phish_01.eml")
    print(json.dumps(parse(sys.argv[1]), indent=2))
