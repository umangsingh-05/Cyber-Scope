# CyberScope backend

Setup, run commands and API documentation are in the [project README](../README.md).

| File | Responsibility |
|---|---|
| `main.py` | FastAPI routes, request validation, rate limiting, CORS, error responses |
| `chatbot.py` | Intent detection, domain extraction, session context, replies, report assembly |
| `dns_lookup.py` | Domain validation and DNS queries |
| `whois_lookup.py` | WHOIS lookup, timeouts, field extraction |
| `domain_analyzer.py` | SPF, DMARC, CAA, MX and nameserver observations |

Settings are constants at the top of each module: DNS and WHOIS timeouts, rate limit and allowed origins.
To add MongoDB later, save the report returned by `build_report()` from a new storage module,
called by the routes in `main.py`. The lookup modules do not need to change.
