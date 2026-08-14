def detect_port_scan(ip_ports, threshold=10):
    alerts = []

    for ip, ports in ip_ports.items():
        if len(ports) >= threshold:
            alerts.append({
                "type": "Port Scan",
                "level": "HIGH",
                "ip": ip,
                "detail": f"访问了 {len(ports)} 个不同目标端口"
            })

    return alerts


def detect_high_frequency(ip_count, threshold=30):
    alerts = []

    for ip, count in ip_count.items():
        if count >= threshold:
            alerts.append({
                "type": "High Frequency",
                "level": "MEDIUM",
                "ip": ip,
                "detail": f"发送了 {count} 个数据包"
            })

    return alerts

def detect_icmp_flood(icmp_count, threshold=20):
    alerts = []

    for ip, count in icmp_count.items():
        if count >= threshold:
            alerts.append({
                "type": "ICMP Flood",
                "level": "MEDIUM",
                "ip": ip,
                "detail": f"发送了 {count} 个 ICMP 数据包"
            })

    return alerts

def detect_syn_scan(syn_count, syn_ports, syn_threshold=10, port_threshold=10):
    alerts = []

    for ip, count in syn_count.items():

        port_count = len(syn_ports[ip])

        if count >= syn_threshold and port_count >= port_threshold:
            alerts.append({
                "type": "SYN Scan",
                "level": "HIGH",
                "ip": ip,
                "detail": (
                    f"发送了 {count} 个 SYN 数据包，"
                    f"访问了 {port_count} 个不同目标端口"
                )
            })

    return alerts

def detect_all(result):
    syn_alerts = detect_syn_scan(
        result["syn_count"],
        result["syn_ports"]
    )

    port_alerts = detect_port_scan(
        result["ip_ports"]
    )

    syn_scan_ips = {
        alert["ip"]
        for alert in syn_alerts
    }

    port_alerts = [
        alert
        for alert in port_alerts
        if alert["ip"] not in syn_scan_ips
    ]

    alerts = []

    alerts.extend(syn_alerts)
    alerts.extend(port_alerts)

    alerts.extend(
        detect_high_frequency(
            result["ip_count"]
        )
    )

    alerts.extend(
        detect_icmp_flood(
            result["icmp_count"]
        )
    )

    return alerts