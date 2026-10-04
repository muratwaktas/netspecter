"""
NetSpecter MAC Address OUI (Vendor) Resolver.
Maps hardware MAC address prefixes to known hardware vendors.
"""

from __future__ import annotations

# Curated high-frequency OUI database for common network hardware & virtualization
COMMON_OUIS: dict[str, str] = {
    # Virtualization & Cloud
    "00:05:69": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "00:1C:42": "Parallels, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "52:54:00": "QEMU / KVM Virtual NIC",
    "02:42:AC": "Docker Container Bridge",
    # Major Tech & Network Vendors
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "28:CD:C1": "Raspberry Pi Foundation",
    "00:1A:2B": "Cisco Systems",
    "00:00:0C": "Cisco Systems",
    "F4:BD:9E": "Cisco Systems",
    "00:26:08": "Apple, Inc.",
    "3C:07:54": "Apple, Inc.",
    "AC:DE:48": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "40:6C:8F": "Apple, Inc.",
    "00:1E:67": "Intel Corporation",
    "68:05:CA": "Intel Corporation",
    "00:15:17": "Intel Corporation",
    "F8:75:A4": "Intel Corporation",
    "00:14:22": "Dell Inc.",
    "B8:AC:6F": "Dell Inc.",
    "18:03:73": "Dell Inc.",
    "00:17:A4": "Hewlett Packard Enterprise",
    "3C:D9:2B": "Hewlett Packard Enterprise",
    "70:85:C2": "ASUSTek Computer Inc.",
    "00:1F:D0": "GIGA-BYTE TECHNOLOGY",
    "00:1B:FC": "ASUSTek Computer Inc.",
    "00:24:D7": "Samsung Electronics",
    "E4:70:B8": "Samsung Electronics",
    "64:16:66": "Xiaomi Communications",
    "7C:49:EB": "Espressif Inc. (ESP32/ESP8266)",
    "30:AE:A4": "Espressif Inc. (ESP32)",
    "24:0A:C4": "Espressif Inc. (ESP32)",
    "00:04:4B": "NVIDIA Corporation",
    "48:B0:2D": "NVIDIA Corporation",
}


def lookup_mac_vendor(mac: str | None) -> str:
    """Looks up vendor name by MAC address OUI prefix."""
    if not mac:
        return "Unknown"

    cleaned = mac.upper().replace("-", ":").strip()
    prefix = ":".join(cleaned.split(":")[:3])
    return COMMON_OUIS.get(prefix, "Unknown / Unregistered")
