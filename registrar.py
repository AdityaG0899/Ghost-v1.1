import re
import requests

UNAVAILABLE = "Not publicly available"

DOMAIN_PATTERN = re.compile(
    r"(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


def lookup_registrar(domain):
    domain = domain.strip().rstrip(".").lower()

    if not DOMAIN_PATTERN.fullmatch(domain):
        return {"error": "Enter a valid domain, such as example.com."}

    try:
        response = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=15
        )

        if response.status_code == 404:
            return {"error": "No RDAP record found for this domain."}

        response.raise_for_status()
        data = response.json()

        events = {
            event.get("eventAction"): event.get("eventDate", "")[:10]
            for event in data.get("events", [])
        }

        name = UNAVAILABLE
        iana_id = UNAVAILABLE

        for entity in data.get("entities", []):
            if "registrar" not in entity.get("roles", []):
                continue

            vcard = entity.get("vcardArray", [None, []])

            for field in vcard[1]:
                if len(field) >= 4 and field[0] == "fn":
                    name = field[3] or UNAVAILABLE

            for identifier in entity.get("publicIds", []):
                if identifier.get("type", "").lower() == "iana registrar id":
                    iana_id = identifier.get("identifier", UNAVAILABLE)

            break

        return {
            "name": name,
            "iana_id": iana_id,
            "registered": events.get("registration") or UNAVAILABLE,
            "updated": events.get("last changed") or UNAVAILABLE,
            "expires": events.get("expiration") or UNAVAILABLE,
            "status": ", ".join(data.get("status", [])) or UNAVAILABLE,
        }

    except requests.Timeout:
        return {"error": "RDAP lookup timed out. Try again."}

    except (requests.RequestException, ValueError):
        return {"error": "RDAP lookup failed. Check your connection."}