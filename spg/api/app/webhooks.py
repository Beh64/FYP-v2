import ipaddress, os, socket
from urllib.parse import urlparse

ALLOW_PRIVATE = os.getenv("ALLOW_PRIVATE_WEBHOOKS", "0") == "1"  # off by default: merchants cannot aim webhooks at internal hosts. The dev script and compose turn it on for the demo store


def url_ok(url: str) -> tuple[bool, str]:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return False, "Use a full http(s) URL."
    if ALLOW_PRIVATE:
        return True, ""
    try:
        for info in socket.getaddrinfo(u.hostname, u.port or 80):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False, "Webhook URLs cannot point to private addresses."
    except OSError:
        return False, "That host name cannot be found."
    return True, ""
