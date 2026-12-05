import ipaddress
from app.schemas.alert import Alert

def extract_ioc(alert:Alert)->list[dict]:
    return [
        {"type":"ip","value":alert.srcIP,"role":"source"},

        {"type":"ip","value":alert.dstIP,"role":"destination"},

        {"type":"port","value":alert.dstPort,"role":"target_service"},
    ]

    # private is boolean (True or False)