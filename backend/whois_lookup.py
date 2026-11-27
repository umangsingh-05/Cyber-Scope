"""Public WHOIS lookups (python-whois). Personal contact fields are not returned."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime

import whois
from whois.exceptions import (
    UnknownTldError,
    WhoisDomainNotFoundError,
    WhoisError,
    WhoisQuotaExceededError,
)

from dns_lookup import validate_domain

SOCKET_TIMEOUT = 8
TOTAL_TIMEOUT = 15

# A shared, bounded pool: a stuck lookup cannot create unlimited threads.
_pool = ThreadPoolExecutor(max_workers=4)


def _as_list(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def _unique(values) -> list:
    return list(dict.fromkeys(v for v in values if v))


def _date(value):
    """WHOIS dates may be a datetime, a string, or a list of either."""
    items = [v for v in _as_list(value) if v]
    if not items:
        return None
    first = items[0]
    return first.isoformat() if isinstance(first, datetime) else str(first)


def _empty(domain: str, status: str, message: str) -> dict:
    return {
        "domain": domain, "status": status, "message": message,
        "registered_domain": None, "registrar": None, "creation_date": None,
        "expiry_date": None, "updated_date": None, "domain_status": [], "nameservers": [],
    }


def lookup_whois(domain: str) -> dict:
    """status: ok | partial | not_found | timeout | unavailable"""
    domain = validate_domain(domain)
    future = _pool.submit(whois.whois, domain, timeout=SOCKET_TIMEOUT, quiet=True, inc_raw=True)
    try:
        entry = future.result(timeout=TOTAL_TIMEOUT)
    except (FutureTimeout, TimeoutError):
        future.cancel()
        return _empty(domain, "timeout", "The WHOIS lookup timed out. Please try again later.")
    except WhoisDomainNotFoundError:
        return _empty(domain, "not_found",
                      "The WHOIS server returned no match. This alone does not prove the domain is available.")
    except WhoisQuotaExceededError:
        return _empty(domain, "unavailable", "The WHOIS server's query limit was reached. Try again later.")
    except UnknownTldError:
        return _empty(domain, "unavailable", "WHOIS is not supported for this domain extension.")
    except OSError:  # e.g. the initial IANA server query could not connect
        return _empty(domain, "unavailable",
                      "Could not connect to the WHOIS server. Port 43 may be blocked on this network.")
    except (WhoisError, UnicodeError):
        return _empty(domain, "unavailable", "WHOIS information could not be retrieved.")
    except Exception:  # python-whois can raise parser errors on unusual registry output
        return _empty(domain, "unavailable", "The WHOIS response could not be processed.")

    # python-whois reports socket failures as response text instead of raising.
    raw = str(entry.get("raw") or "").strip()
    if raw.startswith("Socket not responding"):
        if "timed out" in raw.lower():
            return _empty(domain, "timeout", "The WHOIS server did not respond in time.")
        return _empty(domain, "unavailable",
                      "Could not connect to the WHOIS server. Port 43 may be blocked on this network.")

    registrar = next(iter(_as_list(entry.get("registrar"))), None)
    registered = next(iter(_as_list(entry.get("domain_name"))), None)
    data = {
        "domain": domain,
        "status": "ok",
        "message": None,
        "registered_domain": str(registered).lower() if registered else None,
        "registrar": str(registrar) if registrar else None,
        "creation_date": _date(entry.get("creation_date")),
        "expiry_date": _date(entry.get("expiration_date")),
        "updated_date": _date(entry.get("updated_date")),
        # "clientTransferProhibited https://icann.org/..." -> "clientTransferProhibited"
        "domain_status": _unique(
            str(s).split(" http")[0].split(" (http")[0].strip() for s in _as_list(entry.get("status"))),
        "nameservers": _unique(str(n).strip().lower().rstrip(".") for n in _as_list(entry.get("name_servers"))),
    }
    key_fields = ("registrar", "creation_date", "expiry_date")
    if not any(data[k] for k in key_fields) and not data["domain_status"] and not data["nameservers"]:
        return _empty(domain, "unavailable",
                      "No usable registration details were returned. They may be restricted by the registry.")
    if not all(data[k] for k in key_fields):
        data["status"] = "partial"
        data["message"] = "Some registration details were not available in the WHOIS response."
    return data
