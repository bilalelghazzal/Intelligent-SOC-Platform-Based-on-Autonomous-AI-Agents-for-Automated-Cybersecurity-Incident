import ipaddress
import json
from functools import lru_cache
from pathlib import Path

DB_PATH = Path(__file__).with_name("threat_intel_db.json")


@lru_cache(maxsize=1)
def load_threat_intel_db() -> dict:
    """Charge la base locale de Threat Intelligence (IP malveillantes et ports/services)."""
    return json.loads(DB_PATH.read_text(encoding="utf-8"))


def classify_ip_scope(ip_str: str) -> str:
    """Détermine la portée réseau d'une adresse IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "invalid"

    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_private:
        return "private"
    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return "reserved"
    return "public"


def lookup_ip(ip_str: str, role: str = "unknown") -> dict:
    """Enrichit une IP à partir de sa portée réseau et de la base locale."""
    db = load_threat_intel_db()
    scope = classify_ip_scope(ip_str)
    intel_entry = db.get("malicious_ips", {}).get(ip_str)

    return {
        "type": "ip",
        "value": ip_str,
        "role": role,
        "scope": scope,
        "is_private": scope in {"private", "loopback", "link_local"},
        "reputation": intel_entry["reputation"] if intel_entry else "unknown",
        "threat_intel": intel_entry,
    }


def _port_range_category(port: int) -> str:
    if port < 1024:
        return "well_known"
    if port < 49152:
        return "registered"
    return "ephemeral"


def lookup_port(port: int | str, role: str = "target_service") -> dict:
    """Associe un port à son service connu et à une note de risque SOC."""
    db = load_threat_intel_db()
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return {
            "type": "port",
            "value": port,
            "role": role,
            "service": "unknown",
            "category": "invalid",
            "risk_note": "Numéro de port invalide.",
        }

    port_entry = db.get("ports_services", {}).get(str(port_int))
    category = _port_range_category(port_int)

    if port_entry:
        return {
            "type": "port",
            "value": port_int,
            "role": role,
            "service": port_entry["service"],
            "category": category,
            "risk_note": port_entry["risk_note"],
        }

    return {
        "type": "port",
        "value": port_int,
        "role": role,
        "service": "unknown",
        "category": category,
        "risk_note": "Port non répertorié dans la table locale.",
    }


def enrich_iocs(iocs: list[dict]) -> list[dict]:
    """Enrichit une liste d'IOC extraits par Engine via la base locale."""
    enriched = []
    for ioc in iocs:
        ioc_type = ioc.get("type")
        value = ioc.get("value")
        role = ioc.get("role", "unknown")

        if ioc_type == "ip":
            enriched.append(lookup_ip(str(value), role=role))
        elif ioc_type == "port":
            enriched.append(lookup_port(value, role=role))
        else:
            enriched.append({
                "type": ioc_type,
                "value": value,
                "role": role,
                "reputation": "unknown",
            })

    return enriched
