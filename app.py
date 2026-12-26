from flask import Flask, render_template_string, request
import dns.resolver
import re

from registrar import lookup_registrar
from subdomains import lookup_subdomains
from portscan import scan_ports

app = Flask(__name__)


# ---------------- DOMAIN VALIDATION ----------------

def validate_domain(domain):
    domain = domain.strip().lower()

    if domain.startswith("http://"):
        domain = domain[7:]
    elif domain.startswith("https://"):
        domain = domain[8:]

    domain = domain.split("/")[0]
    domain = domain.split(":")[0]

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    return domain if re.match(pattern, domain) else None


# ---------------- DNS LOOKUP ----------------

def lookup_dns(domain):
    records = {}

    for record_type in ["A", "AAAA", "NS", "MX", "TXT"]:
        try:
            answers = dns.resolver.resolve(
                domain,
                record_type,
                lifetime=5
            )
            records[record_type] = [str(a) for a in answers]

        except Exception:
            records[record_type] = []

    return records


# ---------------- REGISTRAR ----------------

def get_registrar(domain):
    try:
        result = lookup_registrar(domain)

        if isinstance(result, dict):
            return result

        return {"Information": str(result)}

    except Exception as error:
        return {"Error": str(error)}


# ---------------- SUBDOMAINS ----------------

def get_subdomains(domain):
    try:
        return lookup_subdomains(domain)
    except Exception as error:
        print("Subdomain Error:", error)
        return []


# ---------------- PORT SCANNER ----------------

def get_port_results(domain):
    try:
        return scan_ports(domain)

    except Exception as error:
        return {
            "ip": None,
            "results": [],
            "error": str(error)
        }


# ---------------- DASHBOARD ----------------

PAGE = r"""
<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>GHOST v1.1 | Cyber Recon</title>

<style>

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

:root {
    --green: #00ff72;
    --green-dark: #00a849;
    --background: #020805;
    --panel: #04130b;
    --border: #087d3d;
    --text: #d8ffe6;
    --muted: #7eaa8d;
}

body {
    background:
        radial-gradient(ellipse at 50% 0%, #06351b 0%, transparent 45%),
        linear-gradient(rgba(0,255,100,.035) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0,255,100,.035) 1px, transparent 1px),
        var(--background);

    background-size: auto, 35px 35px, 35px 35px, auto;

    color: var(--text);
    font-family: Consolas, "Courier New", monospace;
    min-height: 100vh;
    padding: 25px;
}

.container {
    width: 100%;
    max-width: 1600px;
    margin: auto;
}

/* HEADER */

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    padding: 15px 5px 25px;
    border-bottom: 2px solid var(--green-dark);
    margin-bottom: 25px;
}

.brand {
    display: flex;
    align-items: center;
    gap: 18px;
}

.hacker-logo {
    width: 85px;
    height: 85px;
    filter: drop-shadow(0 0 12px rgba(0,255,100,.5));
    flex-shrink: 0;
}

.brand h1 {
    font-size: clamp(28px, 4vw, 55px);
    color: white;
    letter-spacing: 3px;
    font-weight: 900;
}

.brand h1 span {
    color: var(--green);
}

.brand p {
    color: var(--green);
    margin-top: 6px;
    font-size: 13px;
    letter-spacing: 2px;
}

.system-status {
    border: 1px solid var(--green-dark);
    background: rgba(0,255,100,.04);
    padding: 17px 22px;
    border-radius: 8px;
    min-width: 245px;
}

.system-status p {
    color: var(--green);
    font-size: 13px;
    margin: 7px 0;
}

.dot {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--green);
    margin-right: 8px;
    box-shadow: 0 0 8px var(--green);
}

/* SEARCH */

.search-box {
    display: grid;
    grid-template-columns: minmax(180px, .65fr) minmax(0, 2fr) auto;
    align-items: center;
    gap: 20px;

    background: rgba(3, 22, 11, .95);
    border: 1px solid var(--green);
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 18px;

    box-shadow: 0 0 18px rgba(0,255,100,.08);
}

.search-title h2 {
    color: var(--green);
    font-size: 19px;
}

.search-title p {
    color: var(--muted);
    font-size: 11px;
    margin-top: 8px;
}

.search-form {
    display: flex;
    gap: 12px;
    min-width: 0;
}

.search-form input {
    flex: 1;
    min-width: 0;
    padding: 16px;
    background: #010905;
    border: 1px solid var(--border);
    border-radius: 7px;
    color: var(--green);
    font-family: inherit;
    font-size: 14px;
    outline: none;
}

.search-form input:focus {
    border-color: var(--green);
    box-shadow: 0 0 12px rgba(0,255,100,.15);
}

.search-form input::placeholder {
    color: #668b72;
}

.search-form button {
    background: var(--green);
    color: #001b09;
    border: 1px solid var(--green);
    padding: 15px 25px;
    border-radius: 7px;
    font-family: inherit;
    font-weight: bold;
    cursor: pointer;
    white-space: nowrap;
    transition: .25s;
}

.search-form button:hover {
    background: transparent;
    color: var(--green);
    box-shadow: 0 0 15px rgba(0,255,100,.25);
}

/* STATUS BAR */

.status-bar {
    border: 1px solid var(--border);
    background: rgba(0,255,100,.04);
    padding: 12px;
    border-radius: 7px;
    text-align: center;
    color: var(--text);
    font-size: 13px;
    margin-bottom: 20px;
}

.error {
    color: #ff6666;
    border-color: #a83232;
}

/* AUTO FIT GRID */

.grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 480px), 1fr));
    gap: 20px;
    align-items: stretch;
}

/* CARDS */

.card {
    background: linear-gradient(145deg, #04160b, #020b06);
    border: 1px solid var(--green-dark);
    border-radius: 12px;
    padding: 22px;
    min-width: 0;
    overflow: hidden;
    position: relative;
    transition: .25s;
}

.card:hover {
    border-color: var(--green);
    box-shadow: 0 0 17px rgba(0,255,100,.10);
    transform: translateY(-2px);
}

.card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-bottom: 15px;
    border-bottom: 1px solid #15552e;
    margin-bottom: 15px;
}

.card-header h2 {
    color: var(--green);
    font-size: 19px;
}

.badge {
    border: 1px solid var(--green-dark);
    border-radius: 20px;
    padding: 6px 10px;
    font-size: 10px;
    color: var(--green);
    white-space: nowrap;
}

.card h3 {
    font-size: 13px;
    color: #a8ffc0;
    margin: 13px 0 7px;
}

.result {
    background: rgba(0,0,0,.35);
    border: 1px solid #103d22;
    border-radius: 5px;
    padding: 10px;
    margin-bottom: 7px;
    color: #d2f5dc;
    font-size: 12px;
    overflow-wrap: anywhere;
}

.empty {
    color: var(--muted);
    font-size: 12px;
}

.count {
    color: var(--green);
    font-size: 12px;
    margin-bottom: 12px;
}

/* PORT TABLE */

.table-wrap {
    width: 100%;
    overflow-x: auto;
}

.port-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
}

.port-table th {
    color: var(--green);
    background: #062514;
    text-align: left;
    padding: 12px;
    border: 1px solid #12532b;
}

.port-table td {
    padding: 11px;
    border-bottom: 1px solid #12351f;
    color: var(--text);
}

.port-table tr:hover {
    background: rgba(0,255,100,.05);
}

.open {
    color: var(--green);
    font-weight: bold;
}

.closed {
    color: #ff6060;
    font-weight: bold;
}

.filtered {
    color: #ffc65b;
    font-weight: bold;
}

/* SUBDOMAIN LIST */

.subdomain-list {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr));
    gap: 7px;
}

.subdomain-item {
    border: 1px solid var(--green-dark);
    border-radius: 20px;
    padding: 7px 10px;
    font-size: 11px;
    color: var(--text);
    overflow-wrap: anywhere;
}

.subdomain-item::before {
    content: "●";
    color: var(--green);
    margin-right: 8px;
}

/* FOOTER */

.footer {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    border-top: 1px solid var(--green-dark);
    padding: 20px 5px;
    margin-top: 30px;
    color: var(--green);
    font-size: 11px;
}

/* RESPONSIVE */

@media(max-width: 850px) {
    .header {
        flex-wrap: wrap;
    }

    .system-status {
        width: 100%;
    }

    .search-box {
        grid-template-columns: 1fr;
    }
}

@media(max-width: 550px) {
    body {
        padding: 12px;
    }

    .brand {
        gap: 10px;
    }

    .hacker-logo {
        width: 58px;
        height: 58px;
    }

    .brand h1 {
        font-size: 27px;
    }

    .brand p {
        font-size: 9px;
        letter-spacing: 1px;
    }

    .search-form {
        flex-direction: column;
    }

    .search-form button {
        width: 100%;
    }

    .card {
        padding: 15px;
    }

    .card-header h2 {
        font-size: 16px;
    }

    .footer {
        flex-direction: column;
        text-align: center;
    }
}

</style>
</head>

<body>

<div class="container">

    <!-- HEADER -->

    <header class="header">

        <div class="brand">

            <svg class="hacker-logo" viewBox="0 0 100 100"
                 xmlns="http://www.w3.org/2000/svg">

                <path d="M50 5 L78 22 L91 48 L84 79 L50 96 L16 79 L9 48 L22 22 Z"
                      fill="#03150a" stroke="#00ff72" stroke-width="2"/>

                <path d="M20 49 Q21 15 50 12 Q79 15 80 49
                         L72 72 L50 85 L28 72 Z"
                      fill="#071c10" stroke="#00b84e" stroke-width="2"/>

                <path d="M22 43 Q27 14 50 13 Q73 14 78 43
                         L67 39 L50 34 L33 39 Z"
                      fill="#001b0a" stroke="#00ff72" stroke-width="2"/>

                <path d="M31 51 L43 48 L39 55 Z" fill="#00ff72"/>
                <path d="M69 51 L57 48 L61 55 Z" fill="#00ff72"/>

                <path d="M31 66 L69 66 L61 78 L39 78 Z"
                      fill="#020805" stroke="#00a849" stroke-width="2"/>

                <path d="M42 85 L42 94 M58 85 L58 94"
                      stroke="#00ff72" stroke-width="3"/>

            </svg>

            <div>
                <h1>GHOST <span>v1.1</span></h1>
                <p>[ ADVANCED DOMAIN RECONNAISSANCE DASHBOARD ]</p>
            </div>

        </div>

        <div class="system-status">
            <p><span class="dot"></span> Security Tools: Online</p>
            <p><span class="dot"></span> Scanner: Ready</p>
            <p><span class="dot"></span> Status: Idle...</p>
        </div>

    </header>


    <!-- SEARCH -->

    <section class="search-box">

        <div class="search-title">
            <h2>&gt; DOMAIN INTELLIGENCE</h2>
            <p>Enter domain to start reconnaissance...</p>
        </div>

        <form method="POST" class="search-form">

            <input
                type="text"
                name="domain"
                placeholder="Enter domain e.g. example.com"
                value="{{ domain }}"
                required
            >

            <button type="submit">
                ◎ SCAN DOMAIN &gt;&gt;
            </button>

        </form>

    </section>


    {% if error %}
        <div class="status-bar error">
            {{ error }}
        </div>
    {% endif %}


    {% if domain %}

        <div class="status-bar">
            <span class="dot"></span>
            TARGET DOMAIN: {{ domain }}
        </div>


        <main class="grid">


            <!-- DNS -->

            <section class="card">

                <div class="card-header">
                    <h2>▤ DNS Lookup</h2>
                    <span class="badge">DNS RECORDS</span>
                </div>

                {% for record_type, values in dns_records.items() %}

                    <h3>&gt; {{ record_type }} Records</h3>

                    {% if values %}

                        {% for value in values %}
                            <div class="result">{{ value }}</div>
                        {% endfor %}

                    {% else %}
                        <p class="empty">No records found</p>
                    {% endif %}

                {% endfor %}

            </section>


            <!-- REGISTRAR -->

            <section class="card">

                <div class="card-header">
                    <h2>▥ Registrar Information</h2>
                    <span class="badge">RDAP LOOKUP</span>
                </div>

                {% if registrar %}

                    {% for key, value in registrar.items() %}

                        <h3>&gt; {{ key.replace("_", " ").title() }}</h3>
                        <div class="result">{{ value }}</div>

                    {% endfor %}

                {% else %}

                    <p class="empty">Registrar information unavailable</p>

                {% endif %}

            </section>


            <!-- SUBDOMAINS -->

            <section class="card">

                <div class="card-header">
                    <h2>⌘ Subdomain Discovery</h2>
                    <span class="badge">CERTIFICATE TRANSPARENCY</span>
                </div>

                <h3>Discovered Subdomains</h3>

                {% if subdomains %}

                    <p class="count">
                        Total Found: {{ subdomains|length }}
                    </p>

                    <div class="subdomain-list">

                        {% for subdomain in subdomains %}
                            <div class="subdomain-item">
                                {{ subdomain }}
                            </div>
                        {% endfor %}

                    </div>

                {% else %}

                    <p class="empty">
                        No public subdomains found or lookup unavailable.
                    </p>

                {% endif %}

            </section>


            <!-- PORT SCANNER -->

            <section class="card">

                <div class="card-header">
                    <h2>⬡ Port Scanner</h2>
                    <span class="badge">TCP CONNECT SCAN</span>
                </div>

                {% if port_results and port_results.get('ip') %}

                    <h3>Target IP Address</h3>

                    <div class="result">
                        {{ port_results.ip }}
                    </div>

                    <h3>Port Scan Results</h3>

                    <div class="table-wrap">

                        <table class="port-table">

                            <thead>
                                <tr>
                                    <th>PORT</th>
                                    <th>SERVICE</th>
                                    <th>STATUS</th>
                                </tr>
                            </thead>

                            <tbody>

                                {% for item in port_results.results %}

                                    <tr>

                                        <td>{{ item.port }}</td>
                                        <td>{{ item.service }}</td>

                                        <td>

                                            {% if item.status == "OPEN" %}
                                                <span class="open">OPEN</span>

                                            {% elif item.status == "CLOSED" %}
                                                <span class="closed">CLOSED</span>

                                            {% else %}
                                                <span class="filtered">
                                                    {{ item.status }}
                                                </span>
                                            {% endif %}

                                        </td>

                                    </tr>

                                {% endfor %}

                            </tbody>

                        </table>

                    </div>

                {% else %}

                    <p class="empty">
                        {{ port_results.get('error', 'Port scan unavailable') }}
                    </p>

                {% endif %}

                <div class="result" style="margin-top:15px;">
                    Only scan systems you own or have explicit permission to test.
                </div>

            </section>


        </main>

    {% endif %}


    <!-- FOOTER -->

    <footer class="footer">

        <span>⬡ GHOST v1.1 | Domain Reconnaissance Tool</span>
        <span>Hack Smart. Scan Responsibly. &gt;&gt;</span>

    </footer>

</div>

</body>
</html>
"""


# ---------------- HOME ROUTE ----------------

@app.route("/", methods=["GET", "POST"])
def dashboard():

    domain = ""
    error = ""
    dns_records = {}
    registrar = {}
    subdomains = []
    port_results = {}

    if request.method == "POST":

        raw_domain = request.form.get("domain", "")
        domain = validate_domain(raw_domain)

        if not domain:
            error = "Please enter a valid domain name."

        else:
            dns_records = lookup_dns(domain)
            registrar = get_registrar(domain)
            subdomains = get_subdomains(domain)
            port_results = get_port_results(domain)

    return render_template_string(
        PAGE,
        domain=domain or "",
        error=error,
        dns_records=dns_records,
        registrar=registrar,
        subdomains=subdomains,
        port_results=port_results
    )


# ---------------- RUN APP ----------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )