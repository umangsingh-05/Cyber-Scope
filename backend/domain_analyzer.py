"""Basic configuration observations derived only from retrieved DNS data."""
from dns_lookup import query

DISCLAIMER = (
    "These are basic public configuration observations, not a complete security audit. "
    "They do not show whether a domain is secure or compromised."
)
_FAILED = ("timeout", "error", "nxdomain")


def _finding(check: str, level: str, detail: str) -> dict:
    """level: informational | warning | not_detected | unavailable"""
    return {"check": check, "level": level, "detail": detail}


def _presence(check: str, result: dict, found: str, missing: str) -> dict:
    if result["status"] in _FAILED:
        return _finding(check, "unavailable", result["message"])
    if result["status"] == "found":
        return _finding(check, "informational", found.format(n=len(result["records"])))
    return _finding(check, "not_detected", missing)


def _mx(result: dict) -> dict:
    if result["status"] == "found" and all(r["host"] == "." for r in result["records"]):
        return _finding("MX records", "informational",
                        "A null MX record states that this domain does not accept email.")
    return _presence("MX records", result, "{n} MX record(s) found.",
                     "No MX record was returned. This is normal for names that do not receive email.")


def _spf(txt: dict) -> dict:
    if txt["status"] in _FAILED:
        return _finding("SPF", "unavailable", txt["message"])
    records = [t for t in txt["records"] if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]
    if not records:
        return _finding("SPF", "not_detected", "No SPF (v=spf1) TXT record was found at this name.")
    if len(records) > 1:
        return _finding("SPF", "warning", "Multiple SPF records were found; SPF evaluation returns an error.")
    terms = records[0].lower().split()
    if "+all" in terms or "all" in terms:
        return _finding("SPF", "warning", f"The SPF record allows any sender: {records[0]}")
    return _finding("SPF", "informational", f"SPF record found: {records[0]}")


def _dmarc(result: dict) -> dict:
    if result["status"] in ("timeout", "error"):
        return _finding("DMARC", "unavailable", result["message"])
    records = [t for t in result["records"] if t.replace(" ", "").startswith("v=DMARC1")]
    if not records:
        return _finding("DMARC", "not_detected",
                        "No DMARC record at this _dmarc name. A parent domain's policy may still apply.")
    if len(records) > 1:
        return _finding("DMARC", "warning", "Multiple DMARC records were found at the same name.")
    tags = dict(
        (k.strip().lower(), v.strip().lower())
        for k, sep, v in (part.partition("=") for part in records[0].split(";")) if sep)
    if tags.get("p") == "none":
        return _finding("DMARC", "warning",
                        f"Policy is p=none, which requests no enforcement (monitoring only): {records[0]}")
    return _finding("DMARC", "informational", f"DMARC record found: {records[0]}")


def analyze(dns_report: dict) -> dict:
    """Needs a full lookup_dns() report. Performs one extra query, for DMARC."""
    domain, records = dns_report["domain"], dns_report["records"]

    if dns_report["status"] == "nxdomain":
        findings = [_finding("DNS availability", "warning",
                             "The resolver reports that this domain does not exist, so other checks were skipped.")]
        findings += [_finding(c, "unavailable", "Not checked because the name did not resolve.")
                     for c in ("Nameservers", "MX records", "SPF", "DMARC", "CAA")]
        return {"findings": findings, "disclaimer": DISCLAIMER}

    found = [t for t, r in records.items() if r["status"] == "found"]
    failed = [t for t, r in records.items() if r["status"] in ("timeout", "error")]
    if found:
        note = f" Could not check: {', '.join(failed)}." if failed else ""
        availability = _finding("DNS availability", "informational",
                                f"Records returned for: {', '.join(found)}.{note}")
    elif failed:
        availability = _finding("DNS availability", "unavailable", "DNS queries did not complete.")
    else:
        availability = _finding("DNS availability", "not_detected", "No records of the checked types.")

    dmarc_result = query(f"_dmarc.{domain}", "TXT")
    findings = [
        availability,
        _presence("Nameservers", records["NS"], "{n} nameserver(s) found.",
                  "No NS record at this name. This is usual for subdomains."),
        _mx(records["MX"]),
        _spf(records["TXT"]),
        _dmarc(dmarc_result),
        _presence("CAA", records["CAA"], "{n} CAA record(s) found.",
                  "No CAA record at this name. Certificate authorities also check parent domains."),
    ]
    return {"findings": findings, "dmarc": dmarc_result, "disclaimer": DISCLAIMER}
