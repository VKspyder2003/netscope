import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_text: str) -> dict:
    """Parse Nmap XML text into a simple Python dictionary."""
    root = ET.fromstring(xml_text)

    hosts = []

    for host in root.findall("host"):
        address_element = host.find("address")
        address = (
            address_element.get("addr")
            if address_element is not None
            else "unknown"
        )

        status_element = host.find("status")
        status = (
            status_element.get("state")
            if status_element is not None
            else "unknown"
        )

        ports = []

        for port in host.findall("./ports/port"):
            state_element = port.find("state")
            service_element = port.find("service")

            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol", "unknown"),
                "state": (
                    state_element.get("state")
                    if state_element is not None
                    else "unknown"
                ),
                "service": (
                    service_element.get("name")
                    if service_element is not None
                    else "unknown"
                ),
                "version": (
                    service_element.get("version", "")
                    if service_element is not None
                    else ""
                ),
            })

        hosts.append({
            "address": address,
            "status": status,
            "ports": ports,
        })

    return {"hosts": hosts}