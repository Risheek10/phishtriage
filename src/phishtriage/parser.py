"""P1: read a .eml file into a ParsedEmail."""
import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from .models import ParsedEmail


#(:#########################################################################################################################
# S1: split raw bytes into header and body...
def _split_headers_body(raw: bytes) -> tuple[bytes, bytes]:
    candidates = []
    
    for sep in (b"\r\n\r\n", b"\n\n"):
        pos = raw.find(sep)
           
        if pos != -1:
            candidates.append((pos, sep))

    if not candidates:
        return raw, b""

    pos, sep = min(candidates)
    return raw[:pos], raw[pos + len(sep):]


# S2: split headers -> (name, value) pairs in orignal order...
def _parse_raw_headers(header_block: bytes) -> list[tuple[str, str]]:
    text = header_block.decode("latin-1")
    headers = []
    
    for line in text.split("\n"):
        if line.startswith((" ", "\t")) and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + "\n" + line)
            
        elif ":" in line:
            name, value = line.split(":", 1)
            headers.append((name, value))

    return [(name, value.rstrip("\r")) for name, value in headers]


# S3.1: (find links -> HTML links keep visible text, plain txt links have none)... (produce urls format model.py)...
class _LinkExtractor(HTMLParser):
    """Reads HTML and collects every <a href="..."> link with its visible text."""

    def __init__(self):
        super().__init__()  # run HTMLParser's own setup 1st...
        self.links = []
        self._href = None   # none = not a link
        self._text = []     # visible text for current link

    def handle_starttag(self, tag, attrs):
        if tag == "a":     # format <a href=" ">
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._text).split())
            self.links.append({"text": text, "href": self._href.strip()})
            self._href = None
    
# S3.2
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+")

def _extract_urls(msg) -> list[dict]:
    """Return [{"text": ..., "href": ...}, ...] from the HTML and plain-text parts."""
    urls = []
    seen = set()

    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue

        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except Exception:
            continue

        if ctype == "text/html":
            extractor = _LinkExtractor()
            extractor.feed(content)
            found = extractor.links
        else:
            found = [{"text": "", "href": u} for u in URL_PATTERN.findall(content)]

        for link in found:
            key = (link["text"], link["href"])
            if link["href"] and key not in seen:
                seen.add(key)
                urls.append(link)

    return urls


# S4: hash the bytes (never open or run them)... using pythons built in hashlib instead of PyCryptodome... 
def _extract_attachments(msg) -> list[dict]:
    """Return [{"filename", "content_type", "sha256", "size"}, ...]. Never opens them."""
    
    attachments = []
    for part in msg.iter_attachments():
        data = part.get_payload(decode=True) or b""
        
        attachments.append({
            "filename": part.get_filename() or "",
            "content_type": part.get_content_type(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        })

    return attachments


# S5: ***Parser Main***...
def parse_eml(path: str) -> ParsedEmail:
    """Read the .eml file, call the helpers above, return one ParsedEmail."""
    with open(path, "rb") as f:
        raw = f.read()

    # S1 + S2: byte exact pieces -> DKIM (one changed byte breaks the sig)...
    header_block, raw_body = _split_headers_body(raw)
    raw_headers = _parse_raw_headers(header_block)
    dkim_headers = [value for name, value in raw_headers
                    if name.strip().lower() == "dkim-signature"]

    # library reading -> for everything else (readable vals)...
    msg = BytesParser(policy=policy.default).parsebytes(raw)


    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply_to_raw = msg.get("Reply-To")
    reply_to = parseaddr(str(reply_to_raw))[1] if reply_to_raw else None
    subject = str(msg.get("Subject", ""))

    return ParsedEmail(
        path=path,
        raw_headers=raw_headers,
        raw_body=raw_body,
        from_addr=from_addr.lower(),
        from_name=from_name,
        reply_to=reply_to.lower() if reply_to else None,
        subject=subject,
        urls=_extract_urls(msg),
        attachments=_extract_attachments(msg),
        dkim_headers=dkim_headers,
    )
#########################################################################################################################:)#