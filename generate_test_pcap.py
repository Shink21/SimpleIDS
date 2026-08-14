from scapy.all import IP, TCP, ICMP, wrpcap


packets = []

# 模拟端口扫描特征
for port in range(20, 41):
    packet = (
        IP(src="192.168.1.100", dst="192.168.1.10")
        /
        TCP(sport=50000, dport=port, flags="S")
    )

    packets.append(packet)


# 模拟大量 ICMP 请求
for _ in range(30):
    packet = (
        IP(src="192.168.1.200", dst="192.168.1.10")
        /
        ICMP()
    )

    packets.append(packet)


wrpcap("captures/attack_test.pcap", packets)

print("测试流量已生成：captures/attack_test.pcap")