
import socket
from concurrent.futures import ThreadPoolExecutor


# Common TCP ports and service names
COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-SUBMISSION",
    993: "IMAPS",
    995: "POP3S",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT"
}


def scan_port(ip, port, service):

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(1.5)

            result = sock.connect_ex((ip, port))

            if result == 0:
                status = "OPEN"

            elif result == 10061:
                status = "CLOSED"

            else:
                status = "FILTERED / TIMEOUT"

            return {
                "port": port,
                "service": service,
                "status": status
            }

    except OSError:

        return {
            "port": port,
            "service": service,
            "status": "ERROR"
        }


def scan_ports(domain):

    try:
        ip = socket.gethostbyname(domain)

    except socket.gaierror:

        return {
            "ip": None,
            "results": [],
            "error": "Domain could not be resolved."
        }

    with ThreadPoolExecutor(max_workers=5) as executor:

        results = list(
            executor.map(
                lambda item: scan_port(
                    ip,
                    item[0],
                    item[1]
                ),
                COMMON_PORTS.items()
            )
        )

    return {
        "ip": ip,
        "results": results,
        "error": None
    }
