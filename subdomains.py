import requests


def lookup_subdomains(domain):

    url = "https://crt.sh/"

    params = {
        "q": f"%.{domain}",
        "output": "json"
    }

    headers = {
        "User-Agent": "Ghost-Recon/1.1"
    }

    try:
        response = requests.get(
            url,
            params=params,
            headers=headers,
            timeout=30
        )

        response.raise_for_status()

        records = response.json()

        subdomains = set()

        for record in records:

            names = record.get(
                "name_value", ""
            ).splitlines()

            for name in names:

                name = name.strip().lower()
                name = name.removeprefix("*.")

                if (
                    name == domain
                    or name.endswith("." + domain)
                ):
                    subdomains.add(name)

        return sorted(subdomains)

    except requests.RequestException as error:
        print("Subdomain API Error:", error)
        return []

    except (ValueError, TypeError) as error:
        print("Subdomain Data Error:", error)
        return []