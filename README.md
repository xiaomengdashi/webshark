# WebShark - PyShark数据包分析工具

使用PyShark实现数据包分析，以Wireshark树状图形式显示数据包结构。

## 功能特性

- 📦 支持分析pcap/pcapng文件
- 🌐 支持实时网络接口捕获
- 🌳 树状图显示协议层次结构
- 📊 显示所有协议字段信息
- 🔍 支持十六进制原始数据显示

## 安装依赖

```bash
pip install -r requirements.txt
```

**注意**: PyShark需要安装Wireshark或TShark。请确保系统已安装：
- Windows: 下载并安装 [Wireshark](https://www.wireshark.org/download.html)
- Linux: `sudo apt-get install tshark` 或 `sudo yum install wireshark`
- macOS: `brew install wireshark`

## 使用方法

### 分析pcap文件

```bash
python packet_analyzer.py -f capture.pcap
```

### 实时捕获网络流量

```bash
# 从默认接口捕获
python packet_analyzer.py -i eth0

# 从指定接口捕获
python packet_analyzer.py -i wlan0
```

### 限制分析的数据包数量

```bash
# 只分析前10个数据包
python packet_analyzer.py -f capture.pcap -n 10
```

## 输出格式

程序会以树状图形式显示每个数据包的完整结构，包括：

- Frame层：基本信息（时间戳、长度等）
- 各协议层：如Ethernet、IP、TCP/UDP等
- 协议字段：每个协议层的所有字段及其值
- 原始数据：十六进制格式的原始数据包内容

示例输出：

```
================================================================================
数据包 #1
================================================================================
时间戳: 2024-01-01 12:00:00
长度: 74 bytes
捕获长度: 74 bytes

协议层树状结构:
┌─ Frame
│  ├─ 接口ID: 0
│  ├─ 封装类型: 1
│  └─ 时间: 2024-01-01 12:00:00

│  └─ [ETHERNET]
│     ├─ dst: aa:bb:cc:dd:ee:ff
│     ├─ src: 11:22:33:44:55:66
│     └─ type: 0x0800

│  └─ [IP]
│     ├─ version: 4
│     ├─ src: 192.168.1.1
│     └─ dst: 192.168.1.100
...
```

## 参数说明

- `-f, --file`: 指定要分析的pcap文件路径
- `-i, --interface`: 指定网络接口名称（用于实时捕获）
- `-n, --count`: 限制分析的数据包数量

## 注意事项

1. 实时捕获需要管理员/root权限
2. 某些字段可能因为权限或协议特性无法访问，程序会自动跳过
3. 分析大文件时建议使用 `-n` 参数限制数据包数量

