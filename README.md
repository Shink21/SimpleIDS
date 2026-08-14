# Simple IDS

一个基于 Python、Scapy 和 Flask 实现的网络流量分析与简易入侵检测系统，通过解析 PCAP 网络抓包文件，提取源 IP、协议、目标端口和 TCP 标志位等流量特征，并结合规则与阈值检测机制，对端口扫描、SYN 扫描、高频流量和 ICMP 异常行为进行识别，同时提供 Web 可视化分析结果与 JSON 报告导出功能。

## 项目功能

- PCAP 文件上传与解析
- TCP / UDP / ICMP 协议统计
- 源 IP 流量统计
- 目标端口访问统计
- Port Scan 检测
- SYN Scan 检测
- 高频流量检测
- ICMP Flood 检测
- 告警风险等级展示
- 重复告警过滤
- 协议分布图展示
- JSON 分析报告导出
- CLI 命令行分析模式
- Web 可视化分析模式
- 异常文件解析处理
- 上传文件大小限制

## 技术栈

- Python
- Flask
- Scapy
- Bootstrap
- Chart.js
- PCAP 网络流量分析
- TCP/IP 协议分析

## 核心原理

系统首先通过 Scapy 读取 PCAP 网络抓包文件，对 IPv4 数据包进行解析，并提取源 IP、传输层协议、目标端口以及 TCP Flags 等关键字段。

随后对流量特征进行统计，并通过规则和阈值进行异常检测。

```text
PCAP 文件
    ↓
Scapy 数据包解析
    ↓
网络字段提取
    ↓
流量特征统计
    ↓
规则 / 阈值检测
    ↓
安全告警
    ↓
告警去重
    ↓
CLI / Flask Web 展示
    ↓
JSON 报告导出
```

主要提取和统计的流量信息包括：

```text
源 IP
协议类型
目标端口
TCP Flags
SYN 数据包数量
不同目标端口数量
ICMP 数据包数量
单个 IP 数据包数量
```

### Port Scan 检测

统计同一源 IP 访问的不同目标端口数量。

```text
源 IP
   ↓
访问多个目标端口
   ↓
统计不同端口数量
   ↓
达到设定阈值
   ↓
Port Scan Alert
```

当同一 IP 在单次流量分析中访问大量不同目标端口时，生成端口扫描告警。

### SYN Scan 检测

通过 TCP SYN 标志位识别 SYN 数据包，并统计同一源 IP 的 SYN 请求数量以及访问的不同目标端口数量。

```text
TCP 数据包
    ↓
检测 SYN Flag
    ↓
统计 SYN 数量
    ↓
统计不同目标端口
    ↓
同时达到阈值
    ↓
SYN Scan Alert
```

当一个 IP 同时产生大量 SYN 数据包并访问多个不同目标端口时，生成高危 SYN Scan 告警。

对于已经被识别为 SYN Scan 的源 IP，系统会过滤对应的普通 Port Scan 告警，减少重复告警。

### 高频流量检测

统计每个源 IP 在 PCAP 文件中的数据包数量。

```text
源 IP
   ↓
统计数据包数量
   ↓
达到设定阈值
   ↓
High Frequency Alert
```

达到阈值后生成中危高频流量告警。

### ICMP Flood 检测

对每个源 IP 的 ICMP 数据包数量进行统计。

```text
ICMP 数据包
    ↓
按源 IP 统计
    ↓
达到设定阈值
    ↓
ICMP Flood Alert
```

达到阈值后生成 ICMP 异常流量告警。

## 项目结构

```text
SimpleIDS/
├── app.py
├── main.py
├── analyzer.py
├── detector.py
├── generate_test_pcap.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── captures/
│   ├── attack_test.pcap
│   └── test.pcap
│
├── templates/
│   ├── index.html
│   └── result.html
│
└── uploads/
    └── .gitkeep
```

主要模块说明：

```text
analyzer.py
    ↓
负责 PCAP 解析与流量特征统计

detector.py
    ↓
负责异常检测、告警生成与告警去重

main.py
    ↓
CLI 命令行分析入口

app.py
    ↓
Flask Web 分析入口

generate_test_pcap.py
    ↓
生成用于规则测试的模拟异常流量
```

## 安装与运行

创建虚拟环境：

```bash
python3 -m venv venv
source venv/bin/activate
```

安装依赖：

```bash
pip install -r requirements.txt
```

### Web 模式

启动 Flask：

```bash
python app.py
```

浏览器访问：

```text
http://127.0.0.1:5000
```

上传 PCAP 文件后即可查看：

- 数据包总数
- 协议统计
- 协议分布图
- Top 源 IP
- Top 目标端口
- 安全告警
- 高危 / 中危告警数量

分析完成后可下载 JSON 格式分析报告。

### CLI 模式

执行：

```bash
python main.py captures/test.pcap
```

或：

```bash
python main.py captures/attack_test.pcap
```

程序会在终端输出流量统计和安全告警。

## 测试样例

`captures` 目录中提供了两份测试流量：

- `test.pcap`：通过 tcpdump 抓取的基础网络流量，用于验证正常流量解析与协议统计
- `attack_test.pcap`：通过 Scapy 构造的模拟异常流量，用于验证 SYN Scan、High Frequency 和 ICMP Flood 检测

也可以重新生成测试攻击流量：

```bash
python generate_test_pcap.py
```

生成的测试数据仅写入 PCAP 文件，不会向真实网络发送数据包。

## 当前限制

当前异常检测主要采用固定规则和阈值机制，并不是完整的生产级 IDS。

目前检测结果主要基于单个 PCAP 文件中的流量统计，尚未实现完整的实时流量监听、滑动时间窗口、连接状态跟踪、跨会话行为关联以及动态阈值。

高频流量和 ICMP Flood 检测目前基于单次抓包中的数据包数量，因此可能受到 PCAP 文件大小和抓包时间长度影响，并存在一定误报可能。

当前 SYN Scan 检测主要通过 SYN 标志位数量与目标端口数量判断，并未完整分析 TCP 三次握手状态。

## 项目用途

本项目主要用于：

- 网络流量分析学习
- TCP/IP 协议分析实践
- Scapy 数据包解析实践
- 基础 IDS 检测规则学习
- 网络异常行为识别
- Flask Web 项目开发实践
- 安全告警与可视化展示