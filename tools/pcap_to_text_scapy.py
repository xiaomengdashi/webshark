#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
将pcap文件解析为Wireshark Packet Details文本格式
使用Scapy实现，不依赖TShark
"""

import sys
from scapy.all import rdpcap, TCP, UDP, IP, IPv6, Ether, ICMP, ARP, SCTP, Raw
from scapy.packet import Packet
from datetime import datetime
import argparse


class PcapToTextConverter:
    """PCAP到Wireshark文本格式转换器"""

    def __init__(self, pcap_file: str, output_file: str = None):
        self.pcap_file = pcap_file
        self.output_file = output_file
        self.lines = []
        self.first_frame_time = None
        self.prev_frame_time = None

    def format_frame_header(self, packet, frame_num: int) -> str:
        """格式化Frame头部"""
        wire_length = len(packet)
        cap_length = len(packet)

        return f"Frame {frame_num}: Packet, {wire_length} bytes on wire ({wire_length * 8} bits), {cap_length} bytes captured ({cap_length * 8} bits)"

    def format_time_info(self, packet, frame_num: int) -> list:
        """格式化时间信息"""
        lines = []

        if packet.time is not None:
            sniff_time = datetime.fromtimestamp(float(packet.time))
        else:
            sniff_time = datetime.now()

        if self.first_frame_time is None:
            self.first_frame_time = packet.time
            self.prev_frame_time = packet.time

        # Arrival Time
        time_str = sniff_time.strftime("%b %d, %Y %H:%M:%S.%f")[:-3] + " 中国标准时间"
        lines.append(f"    Arrival Time: {time_str}")

        # UTC Time
        utc_str = sniff_time.strftime("%b %d, %Y %H:%M:%S.%f")[:-3] + " UTC"
        lines.append(f"    UTC Arrival Time: {utc_str}")

        # Epoch Time
        epoch = float(packet.time)
        lines.append(f"    Epoch Arrival Time: {epoch:.9f}")

        # Time delta
        if self.prev_frame_time is not None:
            delta = float(packet.time) - float(self.prev_frame_time)
            lines.append(f"    [Time delta from previous captured frame: {delta * 1000000:.3f} microseconds]")

        # Time since first frame
        if self.first_frame_time is not None:
            delta_total = float(packet.time) - float(self.first_frame_time)
            lines.append(f"    [Time since reference or first frame: {delta_total:.9f} seconds]")

        lines.append(f"    Frame Number: {frame_num}")
        lines.append(f"    Frame Length: {len(packet)} bytes ({len(packet) * 8} bits)")
        lines.append(f"    Capture Length: {len(packet)} bytes ({len(packet) * 8} bits)")

        # 获取协议列表
        protocols = self._get_protocols(packet)
        lines.append(f"    [Protocols in frame: {':'.join(protocols)}]")

        self.prev_frame_time = packet.time

        return lines

    def _get_protocols(self, packet) -> list:
        """获取协议列表"""
        protocols = ['eth']

        if IP in packet:
            protocols.append('ip')
        elif IPv6 in packet:
            protocols.append('ipv6')

        if TCP in packet:
            protocols.append('tcp')
        elif UDP in packet:
            protocols.append('udp')
        elif SCTP in packet:
            protocols.append('sctp')
        elif ICMP in packet:
            protocols.append('icmp')
        elif ARP in packet:
            protocols.append('arp')

        if Raw in packet:
            protocols.append('data')

        return protocols

    def format_ethernet(self, packet) -> list:
        """格式化Ethernet层"""
        lines = []
        lines.append("Ethernet")

        if Ether in packet:
            eth = packet[Ether]
            lines.append(f"    Destination: {eth.dst}")
            lines.append(f"        Address: {eth.dst}")
            lines.append(f"        .... ..1. = LG bit: Locally Administered Address (this is NOT the factory default)")
            lines.append(f"    Source: {eth.src}")
            lines.append(f"        Address: {eth.src}")
            lines.append(f"    Type: {hex(eth.type)} ({self._get_ethertype_name(eth.type)})")

        return lines

    def _get_ethertype_name(self, ethertype) -> str:
        """获取EtherType名称"""
        types = {
            0x0800: 'IPv4',
            0x86DD: 'IPv6',
            0x0806: 'ARP',
            0x8100: '802.1Q',
        }
        return types.get(ethertype, 'Unknown')

    def format_ip(self, packet) -> list:
        """格式化IP层"""
        lines = []

        if IP in packet:
            ip = packet[IP]
            lines.append("Internet Protocol Version 4, Src: {}, Dst: {}".format(ip.src, ip.dst))

            # 版本和头长度
            version_ihl = ip.version
            ihl = ip.ihl if hasattr(ip, 'ihl') else 5
            lines.append(f"    0100 .... = Version: 4")
            lines.append(f"    .... {ihl:04b} = Header Length: {ihl * 4} bytes ({ihl})")

            # DSCP
            lines.append(f"    Differentiated Services Field: 0x{ip.tos:02x} (DSCP: CS0, ECN: Not-ECT)")

            # 总长度
            lines.append(f"    Total Length: {ip.len}")

            # 标识
            lines.append(f"    Identification: 0x{ip.id:04x} ({ip.id})")

            # 标志
            flags = ip.flags
            df_flag = 'Set' if flags.DF else 'Not set'
            mf_flag = 'Set' if flags.MF else 'Not set'
            lines.append(f"    010. .... = Flags: 0x{flags.value:02x}, Don't fragment")
            lines.append(f"        0... .... = Reserved bit: Not set")
            lines.append(f"        .1.. .... = Don't fragment: {df_flag}")
            lines.append(f"        ..0. .... = More fragments: {mf_flag}")

            # 片偏移
            lines.append(f"    ...{ip.frag:012b} = Fragment Offset: {ip.frag}")

            # TTL
            lines.append(f"    Time to Live: {ip.ttl}")

            # 协议
            proto_name = self._get_ip_proto_name(ip.proto)
            lines.append(f"    Protocol: {proto_name} ({ip.proto})")

            # 校验和
            lines.append(f"    Header Checksum: 0x{ip.chksum:04x} [validation disabled]")

            # 地址
            lines.append(f"    Source Address: {ip.src}")
            lines.append(f"    Destination Address: {ip.dst}")

        elif IPv6 in packet:
            ip6 = packet[IPv6]
            lines.append(f"Internet Protocol Version 6, Src: {ip6.src}, Dst: {ip6.dst}")
            lines.append(f"    Version: 6")
            lines.append(f"    Traffic Class: 0x00")
            lines.append(f"    Flow Label: 0x00000")
            lines.append(f"    Payload Length: {ip6.plen}")
            lines.append(f"    Next Header: {ip6.nh} ({self._get_ip_proto_name(ip6.nh)})")
            lines.append(f"    Hop Limit: {ip6.hlim}")
            lines.append(f"    Source Address: {ip6.src}")
            lines.append(f"    Destination Address: {ip6.dst}")

        return lines

    def _get_ip_proto_name(self, proto) -> str:
        """获取IP协议名称"""
        protos = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP',
            132: 'SCTP',
        }
        return protos.get(proto, 'Unknown')

    def format_tcp(self, packet) -> list:
        """格式化TCP层"""
        lines = []

        if TCP in packet:
            tcp = packet[TCP]
            lines.append(f"Transmission Control Protocol, Src Port: {tcp.sport}, Dst Port: {tcp.dport}")
            lines.append(f"    Source port: {tcp.sport}")
            lines.append(f"    Destination port: {tcp.dport}")
            lines.append(f"    Sequence number: {tcp.seq} (relative sequence number)")

            if tcp.flags:
                flags_str = self._format_tcp_flags(tcp.flags)
                lines.append(f"    Flags: {flags_str}")

            lines.append(f"    Window size value: {tcp.window}")

        return lines

    def _format_tcp_flags(self, flags) -> str:
        """格式化TCP标志"""
        try:
            flags_value = int(flags)
            flag_names = []
            if flags_value & 0x01:  # FIN
                flag_names.append("FIN")
            if flags_value & 0x02:  # SYN
                flag_names.append("SYN")
            if flags_value & 0x04:  # RST
                flag_names.append("RST")
            if flags_value & 0x08:  # PSH
                flag_names.append("PSH")
            if flags_value & 0x10:  # ACK
                flag_names.append("ACK")
            if flags_value & 0x20:  # URG
                flag_names.append("URG")
            if flags_value & 0x40:  # ECE
                flag_names.append("ECE")
            if flags_value & 0x80:  # CWR
                flag_names.append("CWR")

            return ', '.join(flag_names) if flag_names else f'0x{flags_value:02x}'
        except Exception:
            return str(flags)

    def format_udp(self, packet) -> list:
        """格式化UDP层"""
        lines = []

        if UDP in packet:
            udp = packet[UDP]
            lines.append(f"User Datagram Protocol, Src Port: {udp.sport}, Dst Port: {udp.dport}")
            lines.append(f"    Source port: {udp.sport}")
            lines.append(f"    Destination port: {udp.dport}")
            lines.append(f"    Length: {udp.len}")
            lines.append(f"    Checksum: 0x{udp.chksum:04x} [validation disabled]")

        return lines

    def format_sctp(self, packet) -> list:
        """格式化SCTP层"""
        lines = []

        if SCTP in packet:
            sctp = packet[SCTP]
            lines.append(f"Stream Control Transmission Protocol, Src Port: {sctp.sport}, Dst Port: {sctp.dport}")
            lines.append(f"    Source port: {sctp.sport}")
            lines.append(f"    Destination port: {sctp.dport}")
            lines.append(f"    Verification tag: 0x{sctp.tag:08x}")

        return lines

    def format_icmp(self, packet) -> list:
        """格式化ICMP层"""
        lines = []

        if ICMP in packet:
            icmp = packet[ICMP]
            lines.append(f"Internet Control Message Protocol")
            lines.append(f"    Type: {icmp.type}")
            lines.append(f"    Code: {icmp.code}")
            lines.append(f"    Checksum: 0x{icmp.chksum:04x}")

        return lines

    def format_arp(self, packet) -> list:
        """格式化ARP层"""
        lines = []

        if ARP in packet:
            arp = packet[ARP]
            lines.append("Address Resolution Protocol")
            lines.append(f"    Hardware type: {arp.hwtype}")
            lines.append(f"    Protocol type: {hex(arp.ptype)}")
            lines.append(f"    Hardware size: {arp.hwlen}")
            lines.append(f"    Protocol size: {arp.plen}")
            lines.append(f"    Opcode: {arp.op} ({'request' if arp.op == 1 else 'reply'})")
            lines.append(f"    Sender MAC address: {arp.hwsrc}")
            lines.append(f"    Sender IP address: {arp.psrc}")
            lines.append(f"    Target MAC address: {arp.hwdst}")
            lines.append(f"    Target IP address: {arp.pdst}")

        return lines

    def format_data(self, packet) -> list:
        """格式化数据层"""
        lines = []

        if Raw in packet:
            raw = packet[Raw]
            data = raw.load

            lines.append("Data")
            lines.append(f"    Length: {len(data)} bytes")

            # 显示前部分十六进制数据
            hex_data = data.hex()
            if len(hex_data) > 0:
                lines.append(f"    Data: {hex_data[:100]}")

        return lines

    def convert_packet(self, packet, frame_num: int) -> list:
        """转换单个数据包"""
        lines = []

        # Frame header
        lines.append(self.format_frame_header(packet, frame_num))

        # Time info
        lines.extend(self.format_time_info(packet, frame_num))

        # 协议层 - 按顺序添加
        if Ether in packet:
            lines.extend(self.format_ethernet(packet))

        if IP in packet or IPv6 in packet:
            lines.extend(self.format_ip(packet))

        if TCP in packet:
            lines.extend(self.format_tcp(packet))
        elif UDP in packet:
            lines.extend(self.format_udp(packet))
        elif SCTP in packet:
            lines.extend(self.format_sctp(packet))
        elif ICMP in packet:
            lines.extend(self.format_icmp(packet))
        elif ARP in packet:
            lines.extend(self.format_arp(packet))

        if Raw in packet:
            lines.extend(self.format_data(packet))

        return lines

    def convert(self, packet_count: int = None):
        """转换整个pcap文件"""
        print(f"[*] 正在打开文件: {self.pcap_file}")

        try:
            packets = rdpcap(self.pcap_file)
        except Exception as e:
            print(f"[!] 错误: 无法打开pcap文件: {e}")
            return

        print(f"[*] 开始解析...")

        total_lines = []
        frame_num = 1

        for packet in packets:
            lines = self.convert_packet(packet, frame_num)
            total_lines.extend(lines)
            total_lines.append("")  # 空行分隔

            if (frame_num % 10 == 0):
                print(f"[*] 已处理 {frame_num} 个数据包...")

            frame_num += 1

            if packet_count and frame_num > packet_count:
                break

        # 输出结果
        output = self.output_file or self.pcap_file.replace('.pcap', '.txt')
        with open(output, 'w', encoding='utf-8') as f:
            f.write('\n'.join(total_lines))

        print(f"[*] 完成! 输出文件: {output}")
        print(f"[*] 共处理 {frame_num - 1} 个数据包")


def main():
    parser = argparse.ArgumentParser(
        description='将pcap文件转换为Wireshark Packet Details文本格式',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument('-i', '--input', required=True, help='输入pcap文件路径')
    parser.add_argument('-o', '--output', help='输出文本文件路径（默认为输入文件名.txt）')
    parser.add_argument('-n', '--count', type=int, help='要转换的数据包数量')

    args = parser.parse_args()

    converter = PcapToTextConverter(
        pcap_file=args.input,
        output_file=args.output
    )

    converter.convert(packet_count=args.count)


if __name__ == '__main__':
    main()
