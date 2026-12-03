from datetime import datetime, timezone
import ipaddress
from typing import Any, Dict, List
import httpx
from app.core.config import settings


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _attach_meta(item: Dict[str, Any], source_tier: str, is_live: bool = False) -> Dict[str, Any]:
    return {
        **item,
        "source_tier": source_tier,
        "is_live": is_live,
        "checked_at": _now_iso(),
    }

# Curated Threat Intelligence IOC Knowledge Base (AbuseIPDB / VirusTotal / ThreatFox reference samples)
KNOWN_IP_INTEL: Dict[str, Dict[str, Any]] = {
    "185.220.101.45": {
        "reputation": "MALICIOUS",
        "confidence_score": 98,
        "source": "AbuseIPDB (Tor Exit / SSH Brute-Force Botnet)",
        "tags": ["tor-exit-node", "ssh-bruteforce", "credential-stuffing"],
        "details": "Reported 1,420 times on AbuseIPDB for automated SSH brute-force attacks globally.",
    },
    "91.215.85.142": {
        "reputation": "MALICIOUS",
        "confidence_score": 96,
        "source": "AbuseIPDB & ThreatFox C2 Tracker",
        "tags": ["c2-server", "powershell-stager", "cobalt-strike"],
        "details": "Known Command & Control (C2) infrastructure hosting PowerShell stage-2 payloads.",
    },
    "45.155.205.233": {
        "reputation": "MALICIOUS",
        "confidence_score": 92,
        "source": "AbuseIPDB Web Exploit Scanner",
        "tags": ["sql-injection", "web-scanner", "exploit-attempt"],
        "details": "Active scanner targeting public web APIs with SQLi and RCE payloads.",
    },
    "103.145.12.88": {
        "reputation": "SUSPICIOUS",
        "confidence_score": 76,
        "source": "AbuseIPDB Reconnaissance Feed",
        "tags": ["port-scan", "syn-scan", "reconnaissance"],
        "details": "Observed performing aggressive TCP SYN port sweeping across enterprise subnets.",
    },
    "194.26.135.77": {
        "reputation": "MALICIOUS",
        "confidence_score": 89,
        "source": "VirusTotal & AbuseIPDB",
        "tags": ["data-exfiltration", "bulletproof-hosting"],
        "details": "Bulletproof hosting IP associated with unauthorized data staging and exfiltration.",
    },
    "8.8.8.8": {
        "reputation": "CLEAN",
        "confidence_score": 0,
        "source": "Google Public DNS Whitelist",
        "tags": ["public-dns", "trusted"],
        "details": "Legitimate Google Public DNS resolver (note: check query payload for DNS tunneling).",
    },
}

KNOWN_DOMAIN_INTEL: Dict[str, Dict[str, Any]] = {
    "update-telemetry-cdn.ru": {
        "reputation": "MALICIOUS",
        "confidence_score": 97,
        "source": "VirusTotal (18/90 Security Vendors Flagged)",
        "tags": ["malware-dropper", "typosquatting", "c2-domain"],
        "details": "Masquerading as telemetry CDN; distributes obfuscated PowerShell loaders.",
    },
    "c2-beacon-dropper.xyz": {
        "reputation": "MALICIOUS",
        "confidence_score": 99,
        "source": "VirusTotal & URLhaus",
        "tags": ["dns-tunneling", "cobalt-strike", "c2-beacon"],
        "details": "Registered for high-entropy DNS C2 beaconing and command relay.",
    },
    "mega-drop-storage.top": {
        "reputation": "SUSPICIOUS",
        "confidence_score": 84,
        "source": "VirusTotal Domain Feed",
        "tags": ["exfiltration-endpoint", "newly-registered-domain"],
        "details": "Newly registered '.top' domain used as anonymous dropzone for bulk HTTPS uploads.",
    },
}

KNOWN_HASH_INTEL: Dict[str, Dict[str, Any]] = {
    "44d88612fea8a8f36de82e1278abb02f": {
        "reputation": "MALICIOUS",
        "confidence_score": 100,
        "source": "VirusTotal (68/72 Vendors Flagged)",
        "tags": ["trojan-downloader", "lateral-movement", "stage2-loader"],
        "details": "Known malicious binary payload associated with remote execution and credential harvesting.",
    },
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "reputation": "MALICIOUS",
        "confidence_score": 95,
        "source": "VirusTotal Behavioral Sandbox",
        "tags": ["credential-dumping", "lsass-access", "mimikatz-variant"],
        "details": "Executable exhibiting direct LSASS process memory read for NTLM/Kerberos extraction.",
    },
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "reputation": "MALICIOUS",
        "confidence_score": 100,
        "source": "VirusTotal (70/72 Vendors Flagged - Ransomware.LockBit)",
        "tags": ["ransomware", "shadow-copy-delete", "file-encryption"],
        "details": "Confirmed Ransomware payload that deletes Volume Shadow Copies and encrypts network shares.",
    },
}


def is_private_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return False


def check_ip_indicator(ip_val: str) -> Dict[str, Any]:
    if ip_val in KNOWN_IP_INTEL:
        entry = KNOWN_IP_INTEL[ip_val]
        return _attach_meta(
            {
                "indicator_type": "ip",
                "value": ip_val,
                **entry,
            },
            source_tier="CURATED_THREAT_INTEL",
            is_live=False,
        )

    if is_private_ip(ip_val):
        return _attach_meta(
            {
                "indicator_type": "ip",
                "value": ip_val,
                "reputation": "INTERNAL",
                "confidence_score": 10,
                "source": "Internal Asset Inventory (RFC1918)",
                "tags": ["internal-subnet", "corporate-network"],
                "details": f"Internal RFC1918 IP address ({ip_val}). Verify if source host is compromised or performing lateral movement.",
            },
            source_tier="INTERNAL_NETWORK",
            is_live=False,
        )

    # Optional live AbuseIPDB query if configured
    if settings.IOC_MODE == "live" and settings.ABUSEIPDB_API_KEY:
        try:
            with httpx.Client(timeout=4.0) as client:
                resp = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip_val, "maxAgeInDays": 90},
                    headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = int(data.get("abuseConfidenceScore", 0))
                    rep = "MALICIOUS" if score >= 75 else ("SUSPICIOUS" if score >= 30 else "CLEAN")
                    return _attach_meta(
                        {
                            "indicator_type": "ip",
                            "value": ip_val,
                            "reputation": rep,
                            "confidence_score": score,
                            "source": "AbuseIPDB Live API",
                            "tags": [data.get("usageType", "external"), data.get("countryCode", "UNK")],
                            "details": f"AbuseIPDB Live API Confidence Score: {score}% ({data.get('totalReports', 0)} reports).",
                        },
                        source_tier="LIVE_API",
                        is_live=True,
                    )
        except Exception:
            pass

    return _attach_meta(
        {
            "indicator_type": "ip",
            "value": ip_val,
            "reputation": "SUSPICIOUS",
            "confidence_score": 30,
            "source": "SentinelAI Unverified External IP Notice (Offline Mode)",
            "tags": ["external-ip", "unverified-no-live-feed"],
            "details": "External IP not verified against live Threat Intel feed (IOC_MODE=mock or API key not configured). Treated below escalation threshold.",
        },
        source_tier="HEURISTIC_UNVERIFIED",
        is_live=False,
    )


def check_domain_indicator(domain_val: str) -> Dict[str, Any]:
    d_lower = domain_val.lower().strip()
    if d_lower in KNOWN_DOMAIN_INTEL:
        return _attach_meta(
            {
                "indicator_type": "domain",
                "value": d_lower,
                **KNOWN_DOMAIN_INTEL[d_lower],
            },
            source_tier="CURATED_THREAT_INTEL",
            is_live=False,
        )

    if settings.IOC_MODE == "live" and settings.VIRUSTOTAL_API_KEY:
        try:
            with httpx.Client(timeout=4.0) as client:
                resp = client.get(
                    f"https://www.virustotal.com/api/v3/domains/{d_lower}",
                    headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                )
                if resp.status_code == 200:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious = int(stats.get("malicious", 0))
                    total = max(1, sum(int(v) for v in stats.values()))
                    score = min(100, int((malicious / total) * 100) + (40 if malicious > 3 else 0))
                    rep = "MALICIOUS" if malicious >= 3 else ("SUSPICIOUS" if malicious >= 1 else "CLEAN")
                    return _attach_meta(
                        {
                            "indicator_type": "domain",
                            "value": d_lower,
                            "reputation": rep,
                            "confidence_score": score,
                            "source": "VirusTotal Live API v3",
                            "tags": ["vt-scanned", "live-domain-intel"],
                            "details": f"VirusTotal Live API flagged domain by {malicious}/{total} vendors.",
                        },
                        source_tier="LIVE_API",
                        is_live=True,
                    )
        except Exception:
            pass

    if "c2-" in d_lower or "c2beacon" in d_lower or "dropper" in d_lower:
        return _attach_meta(
            {
                "indicator_type": "domain",
                "value": d_lower,
                "reputation": "SUSPICIOUS",
                "confidence_score": 70,
                "source": "Domain Naming Pattern Heuristic",
                "tags": ["c2-naming-pattern", "unverified-live"],
                "details": f"Domain '{d_lower}' contains explicit C2/dropper naming indicators.",
            },
            source_tier="HEURISTIC_UNVERIFIED",
            is_live=False,
        )

    common_abused_tlds = (".ru", ".xyz", ".top", ".tk", ".cn", ".pw")
    if d_lower.endswith(common_abused_tlds):
        return _attach_meta(
            {
                "indicator_type": "domain",
                "value": d_lower,
                "reputation": "CLEAN",
                "confidence_score": 20,
                "source": "TLD Advisory Only (No Threat Intel Match)",
                "tags": ["unverified-tld-monitor", "no-intel-match"],
                "details": f"Domain '{d_lower}' uses a commonly abused TLD, but no curated or live Threat Intel match was found (not escalated on TLD alone).",
            },
            source_tier="HEURISTIC_UNVERIFIED",
            is_live=False,
        )

    return _attach_meta(
        {
            "indicator_type": "domain",
            "value": d_lower,
            "reputation": "CLEAN",
            "confidence_score": 10,
            "source": "Local Domain Baseline (No Live Threat Intel)",
            "tags": ["standard-domain"],
            "details": "No malicious Threat Intel match found for this domain.",
        },
        source_tier="HEURISTIC_UNVERIFIED",
        is_live=False,
    )


def check_hash_indicator(hash_val: str) -> Dict[str, Any]:
    h_lower = hash_val.lower().strip()
    if h_lower in KNOWN_HASH_INTEL:
        return _attach_meta(
            {
                "indicator_type": "file_hash",
                "value": h_lower,
                **KNOWN_HASH_INTEL[h_lower],
            },
            source_tier="CURATED_THREAT_INTEL",
            is_live=False,
        )

    if settings.IOC_MODE == "live" and settings.VIRUSTOTAL_API_KEY:
        try:
            with httpx.Client(timeout=4.0) as client:
                resp = client.get(
                    f"https://www.virustotal.com/api/v3/files/{h_lower}",
                    headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                )
                if resp.status_code == 200:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious = int(stats.get("malicious", 0))
                    total = max(1, sum(int(v) for v in stats.values()))
                    score = min(100, int((malicious / total) * 100) + (40 if malicious > 3 else 0))
                    rep = "MALICIOUS" if malicious >= 3 else ("SUSPICIOUS" if malicious >= 1 else "CLEAN")
                    return _attach_meta(
                        {
                            "indicator_type": "file_hash",
                            "value": h_lower,
                            "reputation": rep,
                            "confidence_score": score,
                            "source": "VirusTotal Live API v3",
                            "tags": ["vt-scanned"],
                            "details": f"Flagged by {malicious}/{total} security vendors on VirusTotal.",
                        },
                        source_tier="LIVE_API",
                        is_live=True,
                    )
        except Exception:
            pass

    return _attach_meta(
        {
            "indicator_type": "file_hash",
            "value": h_lower,
            "reputation": "SUSPICIOUS",
            "confidence_score": 35,
            "source": "SentinelAI Hash Lookup (Unverified Offline)",
            "tags": ["unverified-binary", "no-live-vt"],
            "details": "File hash captured in security event; live VirusTotal check not configured.",
        },
        source_tier="HEURISTIC_UNVERIFIED",
        is_live=False,
    )


def enrich_alert_iocs(normalized_alert: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Module 2: IOC Enrichment
    Extracts and enriches IP addresses, Domains, and File Hashes from the normalized alert.
    """
    results: List[Dict[str, Any]] = []
    seen = set()

    src_ip = normalized_alert.get("src_ip")
    if src_ip and src_ip not in seen:
        seen.add(src_ip)
        results.append(check_ip_indicator(src_ip))

    dst_ip = normalized_alert.get("dst_ip")
    if dst_ip and dst_ip not in seen and not is_private_ip(dst_ip):
        seen.add(dst_ip)
        results.append(check_ip_indicator(dst_ip))

    domain = normalized_alert.get("domain")
    if domain and domain not in seen:
        seen.add(domain)
        results.append(check_domain_indicator(domain))

    file_hash = normalized_alert.get("file_hash")
    if file_hash and file_hash not in seen:
        seen.add(file_hash)
        results.append(check_hash_indicator(file_hash))

    return results
