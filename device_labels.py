#!/usr/bin/env python3
"""Best-effort device-type labels from MAC + vendor string. Pure, offline-testable."""
import re
import ps_kicker

_MACISH = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2})+$", re.IGNORECASE)

HOST_LABELS = [
    ("ipad",        "Apple iPad"),
    ("iphone",      "iPhone"),
    ("appletv",     "Apple TV"),
    ("apple-tv",    "Apple TV"),
    ("macbook",     "Mac"),
    ("imac",        "Mac"),
    ("playstation", "PlayStation"),
    ("ps5",         "PlayStation"),
    ("ps4",         "PlayStation"),
    ("xbox",        "Xbox"),
    ("switch",      "Nintendo Switch"),
    ("bravia",      "Sony TV"),
    ("webos",       "LG TV"),
    ("aquos",       "Sharp TV"),
    ("roku",        "Roku TV"),
    ("firetv",      "Fire TV"),
    ("chromecast",  "Chromecast"),
    ("shield",      "Nvidia Shield"),
    ("androidtv",   "Android TV"),
    ("android",     "Android"),
    ("pixel",       "Pixel (Android)"),
    ("galaxy",      "Galaxy (Android)"),
    ("oneplus",     "OnePlus (Android)"),
    ("redmi",       "Xiaomi (Android)"),
    ("xiaomi",      "Xiaomi (Android)"),
    ("oppo",        "Oppo (Android)"),
    ("vivo",        "Vivo (Android)"),
    ("desktop",     "PC/Laptop"),
    ("laptop",      "PC/Laptop"),
]

VENDOR_LABELS = [
    ("sony interactive", "PlayStation"),
    ("nintendo",         "Nintendo Switch"),
    ("microsoft",        "Xbox/PC"),
    ("apple",            "Apple (iPhone/iPad/Mac)"),
    ("samsung",          "Samsung (phone/TV)"),
    ("google",           "Google/Nest"),
    ("nest labs",        "Google/Nest"),
    ("amazon",           "Amazon (Echo/Fire TV)"),
    ("roku",             "Roku TV"),
    ("lg electronics",   "LG TV"),
    ("vizio",            "Vizio TV"),
    ("hisense",          "Hisense TV"),
    ("tcl",              "TCL TV"),
    ("huawei",           "Huawei (Android)"),
    ("xiaomi",           "Xiaomi (Android)"),
    ("oneplus",          "OnePlus (Android)"),
    ("guangdong oppo",   "Oppo (Android)"),
    ("vivo mobile",      "Vivo (Android)"),
    ("motorola",         "Motorola (Android)"),
    ("espressif",        "IoT (ESP32/8266)"),
    ("raspberry",        "Raspberry Pi"),
    ("dell",             "Dell PC"),
    ("hewlett",          "HP PC"),
    ("lenovo",           "Lenovo PC"),
    ("intel",            "PC/Laptop"),
    ("realtek",          "PC/Laptop"),
    ("liteon",           "PC/Laptop"),
    ("azurewave",        "Laptop/IoT Wi-Fi"),
    ("cloud network",    "PC/Laptop (Foxconn)"),
    ("hon hai",          "PC/Laptop (Foxconn)"),
    ("tp-link",          "Router/AP/IoT"),
    ("netgear",          "Router/AP"),
    ("arcadyan",         "Router/AP"),
    ("askey",            "Router/AP"),
    ("arris",            "Router/Modem"),
    ("technicolor",      "Router/Modem"),
    ("ubiquiti",         "Router/AP"),
]


def is_randomized(mac: str) -> bool:
    """Locally-administered address (2nd-LSB of first octet set) => private/randomized MAC."""
    return bool(int(mac.split(":")[0], 16) & 0b10)


def _has_real_vendor(vendor: str) -> bool:
    return bool(vendor) and not _MACISH.match(vendor.strip())


def classify_device(mac: str, vendor: str, host: str = "") -> str:
    """Return a friendly device-type label. Never raises. Hostname wins when present."""
    h = (host or "").lower()
    for kw, label in HOST_LABELS:
        if kw in h:
            return label
    if h and "tv" in re.split(r"[^a-z0-9]+", h):
        return "TV"

    try:
        if ps_kicker.is_playstation(mac):
            return "PlayStation"
    except ValueError:
        pass

    # Private/randomized MACs lie about OUI. Don't call a Pixel an iPhone
    # just because scapy's vendor db guessed from three random octets.
    try:
        randomized = is_randomized(mac)
    except ValueError:
        randomized = False

    if _has_real_vendor(vendor) and not randomized:
        v = vendor.lower()
        for kw, label in VENDOR_LABELS:
            if kw in v:
                return label
        return vendor

    try:
        return "private MAC (phone/laptop)" if is_randomized(mac) else "unknown"
    except ValueError:
        return "unknown"
