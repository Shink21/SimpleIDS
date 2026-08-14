from analyzer import analyze_pcap

import sys

from analyzer import analyze_pcap
from detector import detect_all

if len(sys.argv) < 2:
    print("用法: python main.py <pcap文件>")
    sys.exit(1)

file_path = sys.argv[1]

result = analyze_pcap(file_path)


print("========== 流量分析报告 ==========")

print(f"\n数据包总数: {result['total_packets']}")


print("\n========== IP 统计 ==========")

for ip, count in result["ip_count"].most_common():
    print(f"{ip:<18} {count} packets")


print("\n========== 协议统计 ==========")

for protocol, count in result["protocol_count"].items():
    print(f"{protocol:<10} {count}")


print("\n========== 常见目标端口 ==========")

for port, count in result["port_count"].most_common(10):
    print(f"{port:<8} {count}")

print("\n========== 安全告警 ==========")

alerts = detect_all(result)

if not alerts:
    print("未发现明显异常")
else:
    for alert in alerts:
        print(
            f"[{alert['level']}] "
            f"{alert['type']} | "
            f"{alert['ip']} | "
            f"{alert['detail']}"
        )