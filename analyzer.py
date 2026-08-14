from collections import Counter, defaultdict
from scapy.all import rdpcap, IP, TCP, UDP, ICMP


def analyze_pcap(file_path):
    packets = rdpcap(file_path)

    ip_count = Counter()
    protocol_count = Counter()
    port_count = Counter()

    ip_ports = defaultdict(set)

    icmp_count = Counter()

    syn_count = Counter()
    syn_ports = defaultdict(set)

    for packet in packets:

        # 只分析 IPv4 数据包
        if IP not in packet:
            continue

        src_ip = packet[IP].src

        # 统计每个源 IP 的数据包数量
        ip_count[src_ip] += 1

        # TCP
        if TCP in packet:
            protocol_count["TCP"] += 1

            dst_port = packet[TCP].dport

            port_count[dst_port] += 1
            ip_ports[src_ip].add(dst_port)

            # 获取 TCP flags
            flags = packet[TCP].flags

            # SYN 标志位为 0x02
            if flags & 0x02:
                syn_count[src_ip] += 1
                syn_ports[src_ip].add(dst_port)

        # UDP
        elif UDP in packet:
            protocol_count["UDP"] += 1

            dst_port = packet[UDP].dport

            port_count[dst_port] += 1

        # ICMP
        elif ICMP in packet:
            protocol_count["ICMP"] += 1
            icmp_count[src_ip] += 1

    return {
        "total_packets": len(packets),
        "ip_count": ip_count,
        "protocol_count": protocol_count,
        "port_count": port_count,
        "ip_ports": ip_ports,
        "icmp_count": icmp_count,
        "syn_count": syn_count,
        "syn_ports": syn_ports
    }