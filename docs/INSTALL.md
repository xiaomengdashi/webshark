# 安装说明

## 系统要求

本工具需要安装以下软件：

### 1. Python依赖

```bash
pip install -r requirements.txt
```

### 2. Wireshark/TShark（必需）

PyShark依赖Wireshark的TShark工具来解析数据包。必须安装Wireshark或TShark。

#### Windows安装

1. 下载Wireshark: https://www.wireshark.org/download.html
2. 运行安装程序，确保选择安装TShark
3. 默认安装路径通常是：
   - `C:\Program Files\Wireshark\tshark.exe`
   - `C:\Program Files (x86)\Wireshark\tshark.exe`

如果Wireshark安装在其他位置，可以使用 `-t` 参数指定路径：

```bash
python packet_analyzer.py -f capture.pcap -t "D:\Wireshark\tshark.exe"
```

#### Linux安装

```bash
# Ubuntu/Debian
sudo apt-get install tshark

# CentOS/RHEL
sudo yum install wireshark

# 或者只安装tshark
sudo apt-get install tshark
```

#### macOS安装

```bash
brew install wireshark
```

### 3. 验证安装

安装完成后，可以运行以下命令验证：

```bash
# 检查TShark是否可用
tshark --version

# 或者（Windows）
"C:\Program Files\Wireshark\tshark.exe" --version
```

## 常见问题

### 错误: TShark not found

如果遇到此错误，请：

1. 确认Wireshark已正确安装
2. 检查TShark是否在系统PATH中
3. 使用 `-t` 参数手动指定TShark路径

示例：
```bash
python packet_analyzer.py -f test.pcap -t "C:\Program Files\Wireshark\tshark.exe"
```

### 实时捕获权限问题

在Linux/macOS上，实时捕获需要root权限：

```bash
sudo python packet_analyzer.py -i eth0
```

在Windows上，需要以管理员身份运行PowerShell或命令提示符。

## 测试

安装完成后，可以使用测试脚本创建示例pcap文件：

```bash
python create_test_pcap.py
python packet_analyzer.py -f test_capture.pcap
```

