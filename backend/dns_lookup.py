"""Domain validation and public DNS queries (dnspython)."""
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")
TIMEOUT_SECONDS = 5.0

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_PRIVATE_SUFFIXES = ("local", "localhost", "internal", "lan", "home.arpa")


class InvalidDomainError(ValueError):
    pass


def validate_domain(value: str) -> str:
    """Return the normalised ASCII domain, or raise InvalidDomainError."""
    domain = (value or "").strip().lower()
    if domain.endswith("."):
        domain = domain[:-1]
    if not domain:
        raise InvalidDomainError("No domain name was provided.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise InvalidDomainError("Please enter a domain name, not an IP address.")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise InvalidDomainError("That is not a valid domain name.") from None

    labels = domain.split(".")
    tld = labels[-1]
    if (
        len(domain) > 253
        or len(labels) < 2
        or not all(_LABEL.match(label) for label in labels)
        or not (tld.startswith("xn--") or (tld.isalpha() and len(tld) >= 2))
    ):
        raise InvalidDomainError("That is not a valid domain name. Try something like example.com.")
    if any(domain == s or domain.endswith("." + s) for s in _PRIVATE_SUFFIXES):
        raise InvalidDomainError("Only public domain names are supported.")
    return domain


def _format(record_type: str, rdata):
    if record_type == "MX":
        return {"priority": rdata.preference, "host": rdata.exchange.to_text().rstrip(".") or "."}
    if record_type == "TXT":
        return b"".join(rdata.strings).decode("utf-8", "replace")
    if record_type == "NS":
        return rdata.target.to_text().rstrip(".")
    return rdata.to_text()


def query(name: str, record_type: str) -> dict:
    """Query one record type. Never raises for DNS-level failures.

    status: found | no_record | nxdomain | timeout | error
    """
    def result(status, records=(), message=None):
        return {"status": status, "records": list(records), "message": message}

    try:
        resolver = dns.resolver.Resolver()
        answer = resolver.resolve(name, record_type, lifetime=TIMEOUT_SECONDS)
        records = [_format(record_type, r) for r in answer]
        if record_type == "MX":
            records.sort(key=lambda r: (r["priority"], r["host"]))
        elif record_type in ("NS", "A", "AAAA"):
            records.sort()
        return result("found", records)
    except dns.resolver.NXDOMAIN:
        return result("nxdomain", message="The resolver reports that this name does not exist.")
    except dns.resolver.NoAnswer:
        return result("no_record", message=f"No {record_type} record was returned.")
    except dns.exception.Timeout:
        return result("timeout", message="The DNS query timed out.")
    except dns.resolver.NoNameservers:
        return result("error", message="The DNS servers could not answer this query.")
    except (dns.exception.DNSException, OSError):
        return result("error", message="The DNS query failed.")


def _overall_status(results: dict) -> str:
    statuses = {r["status"] for r in results.values()}
    if "nxdomain" in statuses:
        return "nxdomain"
    failed = statuses & {"timeout", "error"}
    if failed:
        if statuses - {"timeout", "error"}:
            return "partial"
        return "timeout" if failed == {"timeout"} else "error"
    return "ok" if "found" in statuses else "no_records"


def lookup_dns(domain: str, record_types=RECORD_TYPES) -> dict:
    domain = validate_domain(domain)
    with ThreadPoolExecutor(max_workers=len(record_types)) as pool:
        results = dict(zip(record_types, pool.map(lambda t: query(domain, t), record_types)))
    return {"domain": domain, "status": _overall_status(results), "records": results}
