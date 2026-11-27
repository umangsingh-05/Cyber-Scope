"""Rule-based, intent-driven chat engine. All facts in replies come from live lookups."""
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from dns_lookup import RECORD_TYPES, InvalidDomainError, lookup_dns, validate_domain
from domain_analyzer import analyze
from whois_lookup import lookup_whois

# intent -> DNS record types to query
DNS_INTENTS = {
    "dns": RECORD_TYPES,
    "ip": ("A", "AAAA"),
    "mx": ("MX",),
    "ns": ("NS",),
    "txt": ("TXT",),
}
LOOKUP_INTENTS = (*DNS_INTENTS, "whois", "security", "full")

# Order matters: the first match wins.
INTENT_PATTERNS = [
    ("blocked", r"\b(hack\w*|exploit\w*|port ?scan\w*|scan(ning)? (the )?ports?|nmap|brute.?force|d?dos|"
                r"sql ?injection|phish\w*)\b"),
    ("whois", r"\b(who ?is|registrar|registration|registered|expir\w*|creation|created|owner|owns|domain age)\b"),
    ("security", r"\b(security|secure|safe|safety|spf|dmarc|vulnerab\w*)\b"),
    ("mx", r"\b(mx|mail ?servers?|e-?mail servers?|mail exchang\w*)\b"),
    ("ns", r"\b(ns|name ?servers?)\b"),
    ("txt", r"\btxt\b"),
    ("ip", r"\b(ip|ips|ipv4|ipv6|aaaa|a records?|ip address(es)?)\b"),
    ("dns", r"\b(dns|records?|soa|caa)\b"),
    ("full", r"\b(complete|full|everything|analy[sz]\w*|analysis|report|overview|all info\w*|intelligence)\b"),
    ("generic", r"\b(check|look ?up|lookup|inspect|investigate|search|details|info\w*)\b"),
]

LABELS = {
    "dns": "DNS records", "ip": "A and AAAA records", "mx": "MX records", "ns": "NS records",
    "txt": "TXT records", "whois": "WHOIS registration information",
    "security": "DNS configuration observations", "full": "complete DNS and WHOIS report",
}

EXPLANATIONS = {
    "A": "An A record maps a domain name to an IPv4 address.",
    "AAAA": "An AAAA record maps a domain name to an IPv6 address.",
    "MX": "MX records identify the mail servers responsible for receiving emails for a domain. "
          "A lower priority number is tried first.",
    "NS": "NS records name the authoritative nameservers that answer DNS queries for a domain.",
    "TXT": "TXT records hold text. They are often used for domain verification and email policies such as SPF.",
    "CAA": "CAA records state which certificate authorities may issue certificates for a domain.",
    "SOA": "The SOA (Start of Authority) record holds zone details: primary nameserver, admin contact, "
           "serial number and timers.",
    "CNAME": "A CNAME record makes one name an alias of another name.",
    "SPF": "SPF is a TXT record starting with v=spf1 that lists the servers allowed to send mail for a domain.",
    "DMARC": "DMARC is a TXT record at _dmarc.<domain> that tells receivers how to treat mail that fails "
             "SPF/DKIM alignment, and where to send reports.",
    "WHOIS": "WHOIS is a public lookup of domain registration data such as registrar, dates and status. "
             "Some details are often hidden or restricted.",
    "DNS": "DNS (Domain Name System) translates domain names into data such as IP addresses and mail servers.",
}
TERM_PATTERNS = {
    "AAAA": r"\baaaa\b", "A": r"\ba records?\b", "MX": r"\bmx\b|mail ?servers?",
    "NS": r"\bns\b|name ?servers?", "TXT": r"\btxt\b", "CAA": r"\bcaa\b", "SOA": r"\bsoa\b",
    "CNAME": r"\bcname\b", "SPF": r"\bspf\b", "DMARC": r"\bdmarc\b", "WHOIS": r"\bwho ?is\b",
}

HELP_TEXT = (
    "I can look up public DNS and WHOIS information. Try:\n"
    "• Check example.com\n• Find the IP address of example.com\n• Show MX records for example.com\n"
    "• WHOIS lookup for example.com\n• Security overview of example.com\n• What is an MX record?\n"
    "After a lookup, you can say things like \"show its nameservers\"."
)

_EXPLAIN = re.compile(r"\b(explain|what(?:'s| is| are| does| do)|define|meaning|mean|means|how does)\b")
# Phrases that ask about a particular domain's data, not a definition.
_REFERS = re.compile(
    r"\b(its|their|this domain|that domain|the domain|of it|for it)\b|"
    r"\bwhat(?:'s| is| are) the (ip|name ?servers?|mx|ns|txt|dns|mail|whois|expiry|expiration|registrar)")
_FILLER = {"a", "an", "the", "it", "its", "this", "that", "domain", "again", "my", "me", "please", "now",
           "dns", "whois", "mx", "ns", "txt", "ip", "records", "record", "security", "info", "information"}


def extract_domains(message: str):
    """Return (valid_domains, first_error). URLs and e-mail addresses are reduced to their domain."""
    valid, error = [], None
    for token in re.split(r"[\s,;]+", message):
        token = token.strip("\"'`()[]{}<>!?:.")
        if "." not in token or token.lower() in ("e.g", "i.e"):
            continue
        if "://" in token or "/" in token:
            try:
                token = urlsplit(token if "://" in token else f"//{token}").hostname or token
            except ValueError:
                pass
        token = token.rsplit("@", 1)[-1]
        token = re.sub(r"['’]s$", "", token)
        try:
            domain = validate_domain(token)
            if domain not in valid:
                valid.append(domain)
        except InvalidDomainError as exc:
            error = error or str(exc)
    return valid, error


def detect_intent(text: str):
    return next((name for name, pattern in INTENT_PATTERNS if re.search(pattern, text)), None)


def _explain(text: str, last_types: list) -> str:
    terms = [term for term, pattern in TERM_PATTERNS.items() if re.search(pattern, text)]
    if not terms and re.search(r"\b(these|those|them)\b", text) and last_types:
        terms = [t for t in last_types if t in EXPLANATIONS]
    if not terms and re.search(r"\b(these|those|dns records?|record types?)\b", text):
        terms = list(RECORD_TYPES)
    if not terms and re.search(r"\bdns\b", text):
        terms = ["DNS"]
    return "\n".join(f"• {EXPLANATIONS[t]}" for t in terms)


def build_report(domain: str, intent: str) -> dict:
    report = {
        "domain": domain, "lookup_type": intent,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dns": None, "whois": None, "analysis": None,
    }
    if intent != "whois":
        report["dns"] = lookup_dns(domain, DNS_INTENTS.get(intent, RECORD_TYPES))
    if intent in ("whois", "full"):
        report["whois"] = lookup_whois(domain)
    if intent in ("security", "full"):
        report["analysis"] = analyze(report["dns"])
    statuses = [report[k]["status"] for k in ("dns", "whois") if report[k]]
    if all(s == "ok" for s in statuses):
        report["status"] = "ok"
    elif len(statuses) == 1:
        report["status"] = statuses[0]
    else:
        report["status"] = "partial"
    return report


def summarize(report: dict) -> str:
    lines = []
    dns_data, whois_data = report["dns"], report["whois"]
    if dns_data:
        if dns_data["status"] == "nxdomain":
            lines.append("DNS: the resolver reports that this domain does not exist.")
        else:
            for record_type, result in dns_data["records"].items():
                if result["status"] == "found":
                    values = [f"{r['priority']} {r['host']}" if record_type == "MX" else r
                              for r in result["records"]]
                    more = f" (+{len(values) - 4} more in the dashboard)" if len(values) > 4 else ""
                    lines.append(f"{record_type}: {', '.join(values[:4])}{more}")
                else:
                    lines.append(f"{record_type}: {result['message']}")
    if whois_data:
        if whois_data["status"] in ("ok", "partial"):
            for label, key in (("Registrar", "registrar"), ("Created", "creation_date"),
                               ("Expires", "expiry_date")):
                lines.append(f"{label}: {whois_data[key] or 'Not available'}")
        if whois_data["message"]:
            lines.append(f"WHOIS: {whois_data['message']}")
    if report["analysis"]:
        lines.append("Observations:")
        lines += [f"• {f['check']} [{f['level'].replace('_', ' ')}]: {f['detail']}"
                  for f in report["analysis"]["findings"]]
        lines.append(report["analysis"]["disclaimer"])
    return "\n".join(lines)


def handle_message(message: str, context: dict) -> dict:
    """context is held by the browser for the session: domain, pending_intent, record_types."""
    context = dict(context)

    def respond(reply, intent, report=None):
        return {"reply": reply, "intent": intent, "report": report, "context": context}

    domains, domain_error = extract_domains(message)
    # Remove domain-like tokens so that e.g. "whois.com" does not look like a WHOIS request.
    text = " ".join(t for t in message.lower().split() if "." not in t.strip(".?!,"))
    intent = detect_intent(text)

    if intent == "blocked":
        context["pending_intent"] = None
        return respond("I only collect public DNS and WHOIS information. I don't scan, test or exploit systems.",
                       "unsupported")

    explaining = bool(_EXPLAIN.search(text))
    if explaining and not domains and not domain_error and not _REFERS.search(text):
        answer = _explain(text, context.get("record_types") or [])
        if answer:
            return respond(answer, "explain")

    if not domains and re.search(r"^\s*(hi|hello|hey|help)\b|what can you do|how (do i|to) use", text):
        return respond(HELP_TEXT, "help")

    # "check abc" — a target was given, but it is not a domain.
    if not domains and not domain_error:
        target = re.match(r"^(?:check|look ?up|analy[sz]e|inspect|.*\b(?:for|of))\s+([^\s?!]+)[?!]*$", text)
        if target and target.group(1) not in _FILLER and (intent or context.get("pending_intent")):
            domain_error = "That is not a valid domain name. Try something like example.com."

    if domain_error and not domains:
        context["pending_intent"] = intent if intent in LOOKUP_INTENTS else context.get("pending_intent")
        return respond(domain_error, "invalid_domain")

    refers_back = bool(re.search(r"\b(it|its|their|this domain|that domain|the domain|again)\b", text))
    if domains:
        if intent in (None, "generic"):
            # A bare domain answers an earlier "which domain?" question.
            intent = (intent is None and context.get("pending_intent")) or "full"
        domain = domains[0]
    elif intent in LOOKUP_INTENTS:
        domain = context.get("domain")
    elif intent == "generic" and refers_back:
        intent, domain = "full", context.get("domain")
    elif intent == "generic":
        context["pending_intent"] = "full"
        return respond("Which domain should I check? For example: example.com", "need_domain")
    else:
        return respond("Sorry, I don't understand that request. Type \"help\" to see what I can do.",
                       "unsupported")

    if not domain:
        context["pending_intent"] = intent
        return respond(f"Which domain should I use for the {LABELS[intent]}? For example: example.com",
                       "need_domain")

    report = build_report(domain, intent)
    context.update(domain=domain, pending_intent=None,
                   record_types=list(report["dns"]["records"]) if report["dns"] else [])
    reply = f"I'll retrieve the {LABELS[intent]} for {domain}.\n\n{summarize(report)}"
    if len(domains) > 1:
        reply += f"\n\nI handle one domain at a time, so I used {domain}."
    if explaining and report["dns"]:
        reply += "\n\nWhat these records mean:\n" + "\n".join(
            f"• {EXPLANATIONS[t]}" for t in report["dns"]["records"])
    return respond(reply, intent, report)
