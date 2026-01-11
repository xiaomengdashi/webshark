#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
协议解析器模块
"""

from PyQt6.QtWidgets import QTreeWidgetItem
from PyQt6.QtGui import QBrush, QColor
from scapy.all import TCP, UDP, IP, IPv6, Ether, ICMP, ARP, SCTP, Raw


class ProtocolParser:
    """协议解析器基类"""

    @staticmethod
    def get_protocols(packet) -> list:
        """获取协议列表"""
        protocols = []
        if Ether in packet:
            protocols.append("eth")
        if IP in packet:
            protocols.append("ip")
        elif IPv6 in packet:
            protocols.append("ipv6")
        if TCP in packet:
            protocols.append("tcp")
        elif UDP in packet:
            protocols.append("udp")
        elif SCTP in packet:
            protocols.append("sctp")
        elif ICMP in packet:
            protocols.append("icmp")
        elif ARP in packet:
            protocols.append("arp")
        if Raw in packet:
            protocols.append("data")
        return protocols

    @staticmethod
    def get_protocol_name(packet) -> str:
        """获取协议名称"""
        # 优先检查传输层协议
        if SCTP in packet:
            return "SCTP"
        if TCP in packet:
            return "TCP"
        if UDP in packet:
            return "UDP"
        if ICMP in packet:
            return "ICMP"
        if ARP in packet:
            return "ARP"

        # 备用：通过IP层协议号检查
        if Ether in packet:
            eth_type = packet[Ether].type
            if eth_type == 0x0800:
                if IP in packet:
                    ip_proto = packet[IP].proto
                    if ip_proto == 6:
                        return "TCP"
                    elif ip_proto == 17:
                        return "UDP"
                    elif ip_proto == 1:
                        return "ICMP"
                    elif ip_proto == 132:
                        return "SCTP"
                    return f"IP({ip_proto})"
                return "IP"
            elif eth_type == 0x86DD:
                return "IPv6"
            elif eth_type == 0x0806:
                return "ARP"
        return "OTHER"

    @staticmethod
    def get_source(packet) -> str:
        """获取源地址"""
        if IP in packet:
            return packet[IP].src
        elif IPv6 in packet:
            return packet[IPv6].src
        elif ARP in packet:
            return packet[ARP].hwsrc
        return "-"

    @staticmethod
    def get_destination(packet) -> str:
        """获取目标地址"""
        if IP in packet:
            return packet[IP].dst
        elif IPv6 in packet:
            return packet[IPv6].dst
        elif ARP in packet:
            return packet[ARP].hwdst
        return "-"

    @staticmethod
    def get_info(packet) -> str:
        """获取包信息摘要"""
        info_parts = []

        if TCP in packet:
            tcp = packet[TCP]
            flags = ProtocolParser._get_tcp_flags(tcp.flags)
            info_parts.append(f"[{flags}]")
            if tcp.flags & 0x02:
                info_parts.append("SYN")
            if tcp.flags & 0x10:
                info_parts.append("ACK")
            if tcp.flags & 0x01:
                info_parts.append("FIN")
            info_parts.append(f"Seq={tcp.seq}")
            if tcp.flags & 0x10:
                info_parts.append(f"Ack={tcp.ack}")
        elif UDP in packet:
            udp = packet[UDP]
            info_parts.append(f"Len={udp.len}")
        elif SCTP in packet:
            sctp = packet[SCTP]
            info_parts.append(f"Tag=0x{sctp.tag:08x}")
        elif ICMP in packet:
            icmp = packet[ICMP]
            info_parts.append(f"Type={icmp.type}")
        elif ARP in packet:
            arp = packet[ARP]
            if arp.op == 1:
                info_parts.append("Who has")
                info_parts.append(arp.pdst)
                info_parts.append("? Tell")
                info_parts.append(arp.psrc)
            elif arp.op == 2:
                info_parts.append(arp.psrc)
                info_parts.append("is at")
                info_parts.append(arp.hwsrc)

        # 应用层数据
        if Raw in packet:
            raw = packet[Raw]
            data = raw.load[:50] if len(raw.load) > 50 else raw.load
            try:
                data_str = data.decode('ascii', errors='replace')
                if all(32 <= ord(c) < 127 for c in data_str):
                    info_parts.append(f'"{data_str}"')
                else:
                    info_parts.append(f"Data: {data.hex()[:30]}...")
            except:
                info_parts.append(f"Data: {data.hex()[:30]}...")

        return " ".join(info_parts) if info_parts else ""

    @staticmethod
    def _get_tcp_flags(flags) -> str:
        """获取TCP标志字符串"""
        flags_value = int(flags)
        flag_names = []
        if flags_value & 0x01:
            flag_names.append("FIN")
        if flags_value & 0x02:
            flag_names.append("SYN")
        if flags_value & 0x04:
            flag_names.append("RST")
        if flags_value & 0x08:
            flag_names.append("PSH")
        if flags_value & 0x10:
            flag_names.append("ACK")
        if flags_value & 0x20:
            flag_names.append("URG")
        return "|".join(flag_names) if flag_names else ""


class TreeBuilder:
    """树结构构建器"""

    @staticmethod
    def add_tree_item(parent, key, value, color=None):
        """添加树节点，支持颜色"""
        item = QTreeWidgetItem([f"{key}: {value}"])

        if color is None:
            key_lower = key.lower()
            if any(kw in key_lower for kw in ['frame', 'ethernet', 'internet protocol', 'transmission', 'user datagram', 'stream control']):
                item.setForeground(0, QBrush(QColor("#1e40af")))
            elif any(kw in key_lower for kw in ['source', 'destination', 'address']):
                item.setForeground(0, QBrush(QColor("#7c3aed")))
            elif any(kw in key_lower for kw in ['length', 'size', 'count']):
                item.setForeground(0, QBrush(QColor("#059669")))
            elif 'flag' in key_lower:
                item.setForeground(0, QBrush(QColor("#ea580c")))
            else:
                item.setForeground(0, QBrush(QColor("#6b7280")))
        else:
            item.setForeground(0, QBrush(color))

        parent.addChild(item)
        return item

    @staticmethod
    def add_ethernet_layer(packet, tree):
        """添加Ethernet层"""
        eth = packet[Ether]
        item = QTreeWidgetItem(["Ethernet"])
        item.setForeground(0, QBrush(QColor("#1e40af")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)

        # Destination (可展开)
        dst_item = TreeBuilder.add_tree_item(item, "Destination", eth.dst)
        TreeBuilder.add_tree_item(dst_item, "Address", eth.dst)
        # 检查LG bit (最低第二位为1表示本地管理地址)
        dst_bytes = bytes.fromhex(eth.dst.replace(':', ''))
        if len(dst_bytes) == 6:
            lg_bit = (dst_bytes[0] & 0x02) >> 1
            if lg_bit:
                TreeBuilder.add_tree_item(dst_item, ".... ..1. = LG bit", "Locally Administered Address (this is NOT the factory default)")

        # Source (可展开)
        src_item = TreeBuilder.add_tree_item(item, "Source", eth.src)
        TreeBuilder.add_tree_item(src_item, "Address", eth.src)
        src_bytes = bytes.fromhex(eth.src.replace(':', ''))
        if len(src_bytes) == 6:
            lg_bit = (src_bytes[0] & 0x02) >> 1
            if lg_bit:
                TreeBuilder.add_tree_item(src_item, ".... ..1. = LG bit", "Locally Administered Address (this is NOT the factory default)")

        # Type (可展开，显示名称)
        type_names = {
            0x0800: 'IPv4',
            0x86DD: 'IPv6',
            0x0806: 'ARP',
            0x8100: '802.1Q',
        }
        type_name = type_names.get(eth.type, 'Unknown')
        type_item = TreeBuilder.add_tree_item(item, "Type", f"0x{eth.type:04x} ({type_name})")

        tree.addTopLevelItem(item)

    @staticmethod
    def add_ip_layer(packet, tree):
        """添加IP层"""
        ip = packet[IP]
        item = QTreeWidgetItem([f"Internet Protocol Version 4, Src: {ip.src}, Dst: {ip.dst}"])
        item.setForeground(0, QBrush(QColor("#1e40af")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)

        # 版本和头长度
        ihl = ip.ihl if hasattr(ip, 'ihl') else 5
        TreeBuilder.add_tree_item(item, "0100 .... = Version", "4")
        TreeBuilder.add_tree_item(item, f".... {ihl:04b} = Header Length", f"{ihl * 4} bytes ({ihl})")

        # DSCP (可展开)
        dscp_value = (ip.tos >> 2) & 0x3F
        ecn_value = ip.tos & 0x03
        dscp_names = {
            0: 'CS0', 8: 'CS1', 16: 'CS2', 24: 'CS3', 32: 'CS4', 40: 'CS5',
            48: 'CS6', 56: 'CS7', 46: 'EF', 10: 'AF11', 12: 'AF12', 14: 'AF13',
            18: 'AF21', 20: 'AF22', 22: 'AF23', 26: 'AF31', 28: 'AF32',
            30: 'AF33', 34: 'AF41', 36: 'AF42', 38: 'AF43',
        }
        dscp_name = dscp_names.get(dscp_value, f'({dscp_value})')

        ecn_names = {0: 'Not-ECT', 1: 'ECT(1)', 2: 'ECT(0)', 3: 'CE'}
        ecn_name = ecn_names.get(ecn_value, f'({ecn_value})')

        dscp_item = TreeBuilder.add_tree_item(item, "Differentiated Services Field",
                                                f"0x{ip.tos:02x} (DSCP: {dscp_name}, ECN: {ecn_name})")

        dscp_bin = f"{ip.tos >> 2:06b}"
        dscp_full = f"{dscp_bin[:2]} {dscp_bin[2:4]}.."
        TreeBuilder.add_tree_item(dscp_item, dscp_full,
                                  f"Differentiated Services Codepoint: {TreeBuilder._get_dscp_name(dscp_value)} ({dscp_value})")

        ecn_bin = f"{ip.tos & 0x03:02b}"
        ecn_full = f".... ..{ecn_bin}"
        TreeBuilder.add_tree_item(dscp_item, ecn_full,
                                  f"Explicit Congestion Notification: {TreeBuilder._get_ecn_name(ecn_value)} ({ecn_value})")

        TreeBuilder.add_tree_item(item, "Total Length", str(ip.len))
        TreeBuilder.add_tree_item(item, "Identification", f"0x{ip.id:04x} ({ip.id})")

        # 标志（可展开）
        flags = ip.flags
        df_flag = 'Set' if flags.DF else 'Not set'
        mf_flag = 'Set' if flags.MF else 'Not set'
        flags_item = TreeBuilder.add_tree_item(item, "010. .... = Flags", f"0x{flags.value:02x}, Don't fragment")
        TreeBuilder.add_tree_item(flags_item, "0... .... = Reserved bit", "Not set")
        TreeBuilder.add_tree_item(flags_item, ".1.. .... = Don't fragment", df_flag)
        TreeBuilder.add_tree_item(flags_item, "..0. .... = More fragments", mf_flag)

        TreeBuilder.add_tree_item(item, f"...{ip.frag:012b} = Fragment Offset", str(ip.frag))
        TreeBuilder.add_tree_item(item, "Time to Live", str(ip.ttl))

        proto_name = TreeBuilder._get_ip_proto_name(ip.proto)
        TreeBuilder.add_tree_item(item, "Protocol", f"{proto_name} ({ip.proto})")
        TreeBuilder.add_tree_item(item, "Header Checksum", f"0x{ip.chksum:04x} [validation disabled]")
        TreeBuilder.add_tree_item(item, "Source Address", ip.src)
        TreeBuilder.add_tree_item(item, "Destination Address", ip.dst)

        tree.addTopLevelItem(item)

    @staticmethod
    def _get_ip_proto_name(proto) -> str:
        """获取IP协议名称"""
        protos = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 132: 'SCTP'}
        return protos.get(proto, 'Unknown')

    @staticmethod
    def _get_dscp_name(dscp_value) -> str:
        """获取DSCP名称"""
        dscp_names = {
            0: 'Best Effort (CS0)', 8: 'Class Selector 1 (CS1)', 16: 'Class Selector 2 (CS2)',
            24: 'Class Selector 3 (CS3)', 32: 'Class Selector 4 (CS4)', 40: 'Class Selector 5 (CS5)',
            48: 'Class Selector 6 (CS6)', 56: 'Class Selector 7 (CS7)', 10: 'Assured Forwarding 11 (AF11)',
            12: 'Assured Forwarding 12 (AF12)', 14: 'Assured Forwarding 13 (AF13)',
            18: 'Assured Forwarding 21 (AF21)', 20: 'Assured Forwarding 22 (AF22)',
            22: 'Assured Forwarding 23 (AF23)', 26: 'Assured Forwarding 31 (AF31)',
            28: 'Assured Forwarding 32 (AF32)', 30: 'Assured Forwarding 33 (AF33)',
            34: 'Assured Forwarding 41 (AF41)', 36: 'Assured Forwarding 42 (AF42)',
            38: 'Assured Forwarding 43 (AF43)', 46: 'Expedited Forwarding (EF)',
        }
        return dscp_names.get(dscp_value, f'Unknown ({dscp_value})')

    @staticmethod
    def _get_ecn_name(ecn_value) -> str:
        """获取ECN名称"""
        ecn_names = {
            0: 'Not-ECT',
            1: 'ECN-Capable Transport (ECT(1))',
            2: 'ECN-Capable Transport (ECT(0))',
            3: 'Congestion Experienced (CE)',
        }
        return ecn_names.get(ecn_value, f'Unknown ({ecn_value})')

    @staticmethod
    def add_ipv6_layer(packet, tree):
        """添加IPv6层"""
        ip6 = packet[IPv6]
        item = QTreeWidgetItem([f"Internet Protocol Version 6, Src: {ip6.src}, Dst: {ip6.dst}"])
        item.setForeground(0, QBrush(QColor("#0891b2")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)
        TreeBuilder.add_tree_item(item, "Version", "6")
        TreeBuilder.add_tree_item(item, "Traffic Class", f"0x{ip6.tc:02x}")
        TreeBuilder.add_tree_item(item, "Flow Label", f"0x{ip6.fl:05x}")
        TreeBuilder.add_tree_item(item, "Payload Length", str(ip6.plen))
        TreeBuilder.add_tree_item(item, "Next Header", str(ip6.nh))
        TreeBuilder.add_tree_item(item, "Hop Limit", str(ip6.hlim))
        TreeBuilder.add_tree_item(item, "Source Address", ip6.src)
        TreeBuilder.add_tree_item(item, "Destination Address", ip6.dst)
        tree.addTopLevelItem(item)

    @staticmethod
    def add_tcp_layer(packet, tree):
        """添加TCP层 - Wireshark详细格式"""
        tcp = packet[TCP]

        # 计算payload长度
        payload_len = 0
        if Raw in packet:
            raw = packet[Raw]
            payload_len = len(raw.load)

        # 标题行包含 Seq, Ack, Len
        title = f"Transmission Control Protocol, Src Port: {tcp.sport}, Dst Port: {tcp.dport}, Seq: {tcp.seq}, Ack: {tcp.ack}, Len: {payload_len}"
        item = QTreeWidgetItem([title])
        item.setForeground(0, QBrush(QColor("#2563eb")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)

        # Source Port
        TreeBuilder.add_tree_item(item, "Source port", str(tcp.sport))

        # Destination Port
        TreeBuilder.add_tree_item(item, "Destination port", str(tcp.dport))

        # Stream index (可选，用方括号表示)
        TreeBuilder.add_tree_item(item, "[Stream index]", "0")

        # Stream Packet Number (可选)
        TreeBuilder.add_tree_item(item, "[Stream Packet Number]", "1")

        # Conversation completeness (可选)
        TreeBuilder.add_tree_item(item, "[Conversation completeness]", "Incomplete (2)")

        # TCP Segment Len
        TreeBuilder.add_tree_item(item, "[TCP Segment Len]", str(payload_len))

        # Sequence Number (relative)
        TreeBuilder.add_tree_item(item, "Sequence Number", f"{tcp.seq}    (relative sequence number)")

        # Sequence Number (raw)
        TreeBuilder.add_tree_item(item, "Sequence Number (raw)", str(tcp.seq))

        # Next Sequence Number
        next_seq = tcp.seq + payload_len
        TreeBuilder.add_tree_item(item, "[Next Sequence Number]", f"{next_seq}    (relative sequence number)")

        # Acknowledgment Number (relative)
        TreeBuilder.add_tree_item(item, "Acknowledgment Number", f"{tcp.ack}    (relative ack number)")

        # Acknowledgment number (raw)
        TreeBuilder.add_tree_item(item, "Acknowledgment number (raw)", str(tcp.ack))

        # Header Length with binary
        dataofs_bin = f"{tcp.dataofs:04b}"
        TreeBuilder.add_tree_item(item, f"{dataofs_bin} .... = Header Length", f"{tcp.dataofs * 4} bytes ({tcp.dataofs})")

        # Flags with expansion - Wireshark 16位格式
        flags_value = int(tcp.flags)
        flags_str = TreeBuilder._get_tcp_flags_string(flags_value)

        # 16位显示格式：0x018 (PSH, ACK)
        flags_item = TreeBuilder.add_tree_item(item, "Flags", f"0x{flags_value:04x} ({flags_str})")

        # 12位二进制展开格式：000. .... .... = Reserved: Not set
        TreeBuilder.add_tree_item(flags_item, "000. .... ....", "Reserved: Not set")
        TreeBuilder.add_tree_item(flags_item, "...0 .... ....", "Nonce Sum (NS): Not set")
        TreeBuilder.add_tree_item(flags_item, ".... 0... ....", "Congestion Window Reduced (CWR): Not set" if not (flags_value & 0x80) else "Congestion Window Reduced (CWR): Set")
        TreeBuilder.add_tree_item(flags_item, ".... .0.. ....", "ECN-Echo (ECE): Not set" if not (flags_value & 0x40) else "ECN-Echo (ECE): Set")
        TreeBuilder.add_tree_item(flags_item, ".... ..0. ....", "Urgent (URG): Not set" if not (flags_value & 0x20) else "Urgent (URG): Set")
        TreeBuilder.add_tree_item(flags_item, ".... ...1 ....", "Acknowledgment (ACK): Not set" if not (flags_value & 0x10) else "Acknowledgment (ACK): Set")
        TreeBuilder.add_tree_item(flags_item, ".... .... 1...", "Push (PSH): Not set" if not (flags_value & 0x08) else "Push (PSH): Set")
        TreeBuilder.add_tree_item(flags_item, ".... .... .0..", "Reset (RST): Not set" if not (flags_value & 0x04) else "Reset (RST): Set")
        TreeBuilder.add_tree_item(flags_item, ".... .... ..0.", "Syn (SYN): Not set" if not (flags_value & 0x02) else "Syn (SYN): Set")
        TreeBuilder.add_tree_item(flags_item, ".... .... ...0", "Fin (FIN): Not set" if not (flags_value & 0x01) else "Fin (FIN): Set")

        # TCP Flags 汇总显示
        flags_visual = TreeBuilder._get_tcp_flags_visual(flags_value)
        TreeBuilder.add_tree_item(flags_item, "[TCP Flags]", flags_visual)

        # Window
        TreeBuilder.add_tree_item(item, "Window", str(tcp.window))

        # Calculated window size
        TreeBuilder.add_tree_item(item, "[Calculated window size]", str(tcp.window))

        # Window size scaling factor
        TreeBuilder.add_tree_item(item, "[Window size scaling factor]", "-1 (unknown)")

        # Checksum
        TreeBuilder.add_tree_item(item, "Checksum", f"0x{tcp.chksum:04x} [unverified]")
        TreeBuilder.add_tree_item(item, "[Checksum Status]", "Unverified")

        # Urgent Pointer
        TreeBuilder.add_tree_item(item, "Urgent Pointer", str(tcp.urgptr))

        # Timestamps (placeholder)
        TreeBuilder.add_tree_item(item, "[Timestamps]", "")

        # Options (如果有)
        if hasattr(tcp, 'options') and tcp.options:
            TreeBuilder.add_tree_item(item, "Options", f"{len(tcp.options)} bytes")

        # TCP payload (最后一行)
        if payload_len > 0:
            TreeBuilder.add_tree_item(item, f"TCP payload ({payload_len} bytes)", "")

        tree.addTopLevelItem(item)

    @staticmethod
    def _get_tcp_flags_string(flags_value) -> str:
        """获取TCP标志字符串"""
        flag_names = []
        if flags_value & 0x01:
            flag_names.append("FIN")
        if flags_value & 0x02:
            flag_names.append("SYN")
        if flags_value & 0x04:
            flag_names.append("RST")
        if flags_value & 0x08:
            flag_names.append("PSH")
        if flags_value & 0x10:
            flag_names.append("ACK")
        if flags_value & 0x20:
            flag_names.append("URG")
        if flags_value & 0x40:
            flag_names.append("ECE")
        if flags_value & 0x80:
            flag_names.append("CWR")
        return ", ".join(flag_names) if flag_names else "None"

    @staticmethod
    def _get_tcp_flags_visual(flags_value) -> str:
        """获取TCP标志可视化字符串，如 ·······AP···"""
        # 按照从高位到低位的顺序：CWR, ECE, URG, ACK, PSH, RST, SYN, FIN
        visual = ""
        visual += "C" if (flags_value & 0x80) else "·"
        visual += "E" if (flags_value & 0x40) else "·"
        visual += "U" if (flags_value & 0x20) else "·"
        visual += "A" if (flags_value & 0x10) else "·"
        visual += "P" if (flags_value & 0x08) else "·"
        visual += "R" if (flags_value & 0x04) else "·"
        visual += "S" if (flags_value & 0x02) else "·"
        visual += "F" if (flags_value & 0x01) else "·"
        return visual

    @staticmethod
    def add_udp_layer(packet, tree):
        """添加UDP层"""
        udp = packet[UDP]
        item = QTreeWidgetItem([f"User Datagram Protocol, Src Port: {udp.sport}, Dst Port: {udp.dport}"])
        item.setForeground(0, QBrush(QColor("#059669")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)
        TreeBuilder.add_tree_item(item, "Source port", str(udp.sport))
        TreeBuilder.add_tree_item(item, "Destination port", str(udp.dport))
        TreeBuilder.add_tree_item(item, "Length", str(udp.len))
        TreeBuilder.add_tree_item(item, "Checksum", f"0x{udp.chksum:04x}")
        tree.addTopLevelItem(item)

    @staticmethod
    def _get_ppid_name(ppid):
        """获取PPID名称 (基于IANA SCTP Payload Protocol Identifiers注册表)

        参考: https://www.iana.org/assignments/sctp-parameters/sctp-parameters.xhtml
        """
        ppid_names = {
            0: 'Reserved',
            1: 'IUA',  # RFC4233
            2: 'M2UA',  # RFC3331
            3: 'M3UA',  # RFC4666
            4: 'SUA',  # RFC3868
            5: 'M2PA',  # RFC4165
            6: 'V5UA',  # RFC3807
            7: 'H.248',  # ITU-T H.248 Annex H
            8: 'BICC',  # Q.2150.3
            9: 'TALI',  # RFC3094
            10: 'DUA',  # RFC4129
            11: 'ASAP',  # RFC5352
            12: 'ENRP',  # RFC5353
            13: 'H.323',
            14: 'Q.IPC',  # Q.2150.3
            15: 'SIMCO',
            16: 'DDP Segment Chunk',  # RFC5043
            17: 'DDP Stream Session Control',  # RFC5043
            18: 'S1AP',  # 3GPP
            19: 'RUA',  # 3GPP
            20: 'HNBAP',  # 3GPP
            21: 'ForCES-HP',  # RFC5811
            22: 'ForCES-MP',  # RFC5811
            23: 'ForCES-LP',  # RFC5811
            24: 'SBc-AP',  # 3GPP
            25: 'NBAP',  # 3GPP
            27: 'X2AP',  # 3GPP
            28: 'IRCP',  # Inter Router Capability Protocol
            29: 'LCS-AP',  # 3GPP
            30: 'MPICH2',
            31: 'SABP',  # 3GPP
            32: 'FGP',  # Fractal Generator Protocol
            33: 'PPP',  # Ping Pong Protocol
            34: 'CALCAPP',  # CalcApp Protocol
            35: 'SSP',  # Scripting Service Protocol
            36: 'NPMP-CONTROL',  # NetPerfMeter Protocol Control Channel
            37: 'NPMP-DATA',  # NetPerfMeter Protocol Data Channel
            38: 'ECHO',
            39: 'DISCARD',
            40: 'DAYTIME',
            41: 'CHARGEN',  # Character Generator
            42: 'RNA',  # 3GPP
            43: 'M2AP',  # 3GPP
            44: 'M3AP',  # 3GPP
            45: 'SSH over SCTP',
            46: 'Diameter',
            47: 'Diameter over DTLS/SCTP',
            48: 'R14P',
            49: 'GDT',  # Generic Data Transfer Protocol
            50: 'WebRTC DCEP',  # RFC8832
            51: 'WebRTC String',  # RFC8831
            52: 'WebRTC Binary Partial (deprecated)',  # RFC8831
            53: 'WebRTC Binary',  # RFC8831
            54: 'WebRTC String Partial (deprecated)',  # RFC8831
            55: 'PUA',  # 3GPP
            56: 'WebRTC String Empty',  # RFC8831
            57: 'WebRTC Binary Empty',  # RFC8831
            58: 'XwAP',  # 3GPP TS 36.462
            59: 'Xw-Control Plane',  # 3GPP TS 36.462
            60: 'NGAP',  # 3GPP TS 38.413
            61: 'XnAP',  # 3GPP TS 38.423
            62: 'F1AP',  # 3GPP TS 38.473
            63: 'HTTP/SCTP',
            64: 'E1AP',  # 3GPP TS 38.463
            65: 'ELE2',  # Lawful Interception
            66: 'NGAP over DTLS/SCTP',  # 3GPP TS 38.413
            67: 'XnAP over DTLS/SCTP',  # 3GPP TS 38.423
            68: 'F1AP over DTLS/SCTP',  # 3GPP TS 38.473
            69: 'E1AP over DTLS/SCTP',  # 3GPP TS 38.463
            70: 'E2-CP',  # O-RAN Alliance
            71: 'O-RAN D2',  # O-RAN Alliance
            72: 'E2-DU',  # O-RAN Alliance
            73: 'W1AP',  # 3GPP TS 37.473
            4242: 'DTLS Chunk Key-Management Messages',
        }
        return ppid_names.get(ppid, '')

    @staticmethod
    def add_sctp_layer(packet, tree):
        """添加SCTP层 - Wireshark详细格式

        返回: (ngap_payload_data, ngap_ppid) 如果找到NGAP数据，否则返回None
        """
        ngap_data = None
        try:
            sctp = packet[SCTP]
            sport = sctp.sport
            dport = sctp.dport

            # 格式化标题行：Src Port: 38413 (38413), Dst Port: 38412 (38412)
            item = QTreeWidgetItem([f"Stream Control Transmission Protocol, Src Port: {sport} ({sport}), Dst Port: {dport} ({dport})"])
            item.setForeground(0, QBrush(QColor("#7c3aed")))
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)

            TreeBuilder.add_tree_item(item, "Source port", str(sport))
            TreeBuilder.add_tree_item(item, "Destination port", str(dport))
            TreeBuilder.add_tree_item(item, "Verification tag", f"0x{sctp.tag:08x}")
            TreeBuilder.add_tree_item(item, "[Association index]", "disabled (enable in preferences)")
            TreeBuilder.add_tree_item(item, "Checksum", f"0x{sctp.chksum:08x} [unverified]")
            TreeBuilder.add_tree_item(item, "[Checksum Status]", "Unverified")

            # 解析Scapy已经解析好的chunks（从payload链中获取），并检查是否有NGAP payload
            ngap_data = TreeBuilder._parse_sctp_chunks_from_scapy(sctp, item)

            tree.addTopLevelItem(item)
            return ngap_data
        except Exception as e:
            # 如果整个SCTP层解析失败，至少显示基本信息
            try:
                sctp = packet[SCTP]
                item = QTreeWidgetItem(["Stream Control Transmission Protocol"])
                TreeBuilder.add_tree_item(item, "Source port", str(getattr(sctp, 'sport', '?')))
                TreeBuilder.add_tree_item(item, "Destination port", str(getattr(sctp, 'dport', '?')))
                TreeBuilder.add_tree_item(item, "Error", f"Parse failed: {str(e)[:100]}")
                tree.addTopLevelItem(item)
            except:
                pass
            return None

    @staticmethod
    def _parse_sctp_chunks_from_scapy(sctp, parent):
        """从Scapy的payload链解析SCTP chunks

        Scapy已经解析了SCTP chunks，直接使用payload链获取解析好的数据

        返回: (ngap_payload_data, ngap_ppid) 如果找到NGAP数据，否则返回None
        """
        ngap_data = None
        try:
            chunk_count = 0
            max_chunks = 100

            # 遍历Scapy的payload链
            current = sctp.payload
            while current and chunk_count < max_chunks:
                chunk_count += 1
                chunk_class = current.__class__.__name__

                print("Scapy chunk:", chunk_class, chunk_count)

                # 结束条件
                if chunk_class in ['NoPayload', 'Padding']:
                    break

                # 根据chunk类型解析
                if chunk_class == 'SCTPChunkData':
                    result = TreeBuilder._add_scapy_data_chunk(current, parent)
                    # 如果返回NGAP数据，保存它
                    if result:
                        ngap_data = result
                elif chunk_class == 'SCTPChunkSACK':
                    TreeBuilder._add_scapy_sack_chunk(current, parent)
                elif chunk_class == 'SCTPChunkINIT':
                    TreeBuilder._add_scapy_init_chunk(current, parent, 'INIT')
                elif chunk_class == 'SCTPChunkINITACK':
                    TreeBuilder._add_scapy_init_chunk(current, parent, 'INIT ACK')
                elif chunk_class == 'SCTPChunkHEARTBEAT':
                    TreeBuilder._add_scapy_heartbeat_chunk(current, parent, 'HEARTBEAT')
                elif chunk_class == 'SCTPChunkHEARTBEATACK':
                    TreeBuilder._add_scapy_heartbeat_chunk(current, parent, 'HEARTBEAT ACK')
                elif chunk_class == 'SCTPCookieEcho':
                    TreeBuilder._add_scapy_cookie_echo_chunk(current, parent)
                elif chunk_class == 'SCTPCookieAck':
                    TreeBuilder._add_scapy_generic_chunk(current, parent, 'COOKIE ACK')
                elif chunk_class == 'SCTPChunkSHUTDOWN':
                    TreeBuilder._add_scapy_shutdown_chunk(current, parent)
                elif chunk_class == 'SCTPChunkSHUTDOWNACK':
                    TreeBuilder._add_scapy_generic_chunk(current, parent, 'SHUTDOWN ACK')
                elif chunk_class == 'SCTPChunkERROR':
                    TreeBuilder._add_scapy_error_chunk(current, parent)
                elif chunk_class == 'SCTPChunkABORT':
                    TreeBuilder._add_scapy_abort_chunk(current, parent)
                else:
                    # 未知chunk类型，显示基本信息
                    TreeBuilder._add_scapy_unknown_chunk(current, parent, chunk_class)

                # 移动到下一个payload
                if hasattr(current, 'payload'):
                    current = current.payload
                else:
                    break

            return ngap_data
        except Exception as e:
            TreeBuilder.add_tree_item(parent, "[Chunks Parse Error]", str(e)[:100])
            return None
    @staticmethod
    def _add_scapy_data_chunk(chunk, parent):
        """添加Scapy解析的DATA chunk

        返回: (payload_data, ppid) 如果是NGAP协议，否则返回None
        """
        try:
            # Scapy字段名: tsn, stream_id, stream_seq, proto_id, data
            # Scapy将flags拆分为: delay_sack, unordered, beginning, ending
            tsn = getattr(chunk, 'tsn', 0)
            stream_id = getattr(chunk, 'stream_id', getattr(chunk, 'sid', 0))
            stream_seq = getattr(chunk, 'stream_seq', getattr(chunk, 'ssn', 0))
            ppid = getattr(chunk, 'proto_id', getattr(chunk, 'ppid', 0))

            # 计算payload长度
            payload_data = getattr(chunk, 'data', b'')
            payload_len = len(payload_data) if payload_data else 0

            # 解析flags - Scapy已经将flags拆分为单独字段
            # delay_sack (I-Bit): 0=delay SACK, 1=do not delay SACK
            # unordered (U-Bit): 0=ordered, 1=unordered
            # beginning (B-Bit): 0=not first, 1=first segment
            # ending (E-Bit): 0=not last, 1=last segment
            delay_sack = getattr(chunk, 'delay_sack', 0)
            unordered = getattr(chunk, 'unordered', 0)
            beginning = getattr(chunk, 'beginning', 0)
            ending = getattr(chunk, 'ending', 0)

            flags_str = []
            if unordered:
                flags_str.append("unordered")
            else:
                flags_str.append("ordered")

            if beginning and ending:
                flags_str.append("complete segment")
            else:
                if beginning:
                    flags_str.append("beginning")
                if ending:
                    flags_str.append("ending")
                if not beginning and not ending:
                    flags_str.append("partial segment")

            # PPID名称
            ppid_name = TreeBuilder._get_ppid_name(ppid)
            ppid_display = f"{ppid_name} ({ppid})" if ppid_name else str(ppid)

            data_item = QTreeWidgetItem([f"DATA chunk ({', '.join(flags_str)}, TSN: {tsn}, SID: {stream_id}, SSN: {stream_seq}, PPID: {ppid}, payload length: {payload_len} bytes)"])
            parent.addChild(data_item)

            # Chunk type - 可展开子项
            type_item = TreeBuilder.add_tree_item(data_item, "Chunk type", "DATA (0)")
            TreeBuilder.add_tree_item(type_item, "0... .... = Bit", "Stop processing of the packet")
            TreeBuilder.add_tree_item(type_item, ".0.. .... = Bit", "Do not report")

            # Chunk flags - 可展开子项
            # 构建flags字节用于显示
            flags_byte = (delay_sack << 3) | (unordered << 2) | (beginning << 1) | ending
            flags_item = TreeBuilder.add_tree_item(data_item, "Chunk flags", f"0x{flags_byte:02x}")
            TreeBuilder.add_tree_item(flags_item, ".... 0... = I-Bit", "Possibly delay SACK" if not delay_sack else "Do not delay SACK")
            TreeBuilder.add_tree_item(flags_item, ".... .0.. = U-Bit", "Ordered delivery" if not unordered else "Unordered delivery")
            TreeBuilder.add_tree_item(flags_item, ".... ..1. = B-Bit", "First segment" if beginning else "Not first segment")
            TreeBuilder.add_tree_item(flags_item, ".... ...1 = E-Bit", "Last segment" if ending else "Not last segment")

            TreeBuilder.add_tree_item(data_item, "Chunk length", str(16 + payload_len))
            TreeBuilder.add_tree_item(data_item, "Transmission sequence number (relative)", str(tsn))
            TreeBuilder.add_tree_item(data_item, "Transmission sequence number (absolute)", str(tsn))
            TreeBuilder.add_tree_item(data_item, "Stream identifier", f"0x{stream_id:04x}")
            TreeBuilder.add_tree_item(data_item, "Stream sequence number", str(stream_seq))
            TreeBuilder.add_tree_item(data_item, "Payload protocol identifier", ppid_display)

            # 如果是NGAP协议 (PPID 60)，返回payload数据供上层解析
            if ppid == 60 and payload_data:
                return (payload_data, ppid)

            return None

        except Exception as e:
            error_item = QTreeWidgetItem([f"DATA chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)
            return None

    @staticmethod
    def _add_scapy_sack_chunk(chunk, parent):
        """添加Scapy解析的SACK chunk"""
        try:
            # Scapy字段名: cumul_tsn_ack, a_rwnd, n_gap_ack, n_dup_tsn
            cum_tsn = getattr(chunk, 'cumul_tsn_ack', getattr(chunk, 'cum_tsn', 0))
            a_rwnd = getattr(chunk, 'a_rwnd', 0)
            n_gap_ack = getattr(chunk, 'n_gap_ack', getattr(chunk, 'num_gap', 0))
            n_dup_tsn = getattr(chunk, 'n_dup_tsn', getattr(chunk, 'num_dup', 0))

            # 获取gap ack和dup tsn列表
            gap_ack_list = getattr(chunk, 'gap_ack_list', [])
            dup_tsn_list = getattr(chunk, 'dup_tsn_list', [])

            # 创建SACK chunk节点
            sack_item = QTreeWidgetItem([f"SACK chunk (Cumulative TSN: {cum_tsn}, a_rwnd: {a_rwnd}, gaps: {n_gap_ack}, duplicate TSNs: {n_dup_tsn})"])
            parent.addChild(sack_item)

            # Chunk type - 可展开子项
            type_item = TreeBuilder.add_tree_item(sack_item, "Chunk type", "SACK (3)")
            TreeBuilder.add_tree_item(type_item, "0... .... = Bit", "Stop processing of the packet")
            TreeBuilder.add_tree_item(type_item, ".0.. .... = Bit", "Do not report")

            # Chunk flags - 可展开子项
            flags_item = TreeBuilder.add_tree_item(sack_item, "Chunk flags", "0x00")
            TreeBuilder.add_tree_item(flags_item, ".... ...0 = Nonce sum", "0")

            TreeBuilder.add_tree_item(sack_item, "Chunk length", str(16 + n_gap_ack * 4 + n_dup_tsn * 4))
            TreeBuilder.add_tree_item(sack_item, "Cumulative TSN ACK (relative)", str(cum_tsn))
            TreeBuilder.add_tree_item(sack_item, "Cumulative TSN ACK (absolute)", str(cum_tsn))
            TreeBuilder.add_tree_item(sack_item, "Advertised receiver window credit (a_rwnd)", str(a_rwnd))
            TreeBuilder.add_tree_item(sack_item, "Number of gap acknowledgement blocks", str(n_gap_ack))
            TreeBuilder.add_tree_item(sack_item, "Number of duplicated TSNs", str(n_dup_tsn))

            # 显示Gap Ack Blocks
            if n_gap_ack > 0 and gap_ack_list:
                gap_item = TreeBuilder.add_tree_item(sack_item, f"Gap Ack Blocks ({n_gap_ack})", "")
                for i, (start, end) in enumerate(gap_ack_list):
                    TreeBuilder.add_tree_item(gap_item, f"  Block [{i}]", f"start {start}, end {end}")

            # 显示Duplicate TSNs
            if n_dup_tsn > 0 and dup_tsn_list:
                dup_item = TreeBuilder.add_tree_item(sack_item, f"Duplicate TSNs ({n_dup_tsn})", "")
                for i, dup_tsn in enumerate(dup_tsn_list):
                    TreeBuilder.add_tree_item(dup_item, f"  TSN [{i}]", str(dup_tsn))

        except Exception as e:
            error_item = QTreeWidgetItem([f"SACK chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_init_chunk(chunk, parent, chunk_name):
        """添加Scapy解析的INIT/INIT ACK chunk"""
        try:
            init_tag = getattr(chunk, 'init_tag', 0)
            a_rwnd = getattr(chunk, 'a_rwnd', 0)
            num_out = getattr(chunk, 'num_out_streams', 0)
            num_in = getattr(chunk, 'num_in_streams', 0)

            init_item = QTreeWidgetItem([f"{chunk_name} chunk (Initiate tag: 0x{init_tag:08x}, a_rwnd: {a_rwnd}, outbound streams: {num_out}, inbound streams: {num_in})"])
            parent.addChild(init_item)

            TreeBuilder.add_tree_item(init_item, "Chunk type", f"{chunk_name} ({'1' if chunk_name == 'INIT' else '2'})")
            TreeBuilder.add_tree_item(init_item, "Chunk flags", "0x00")
            TreeBuilder.add_tree_item(init_item, "Chunk length", str(20 + num_out * 2 + num_in * 2))
            TreeBuilder.add_tree_item(init_item, "Initiate tag", f"0x{init_tag:08x}")
            TreeBuilder.add_tree_item(init_item, "Advertised receiver window credit (a_rwnd)", str(a_rwnd))
            TreeBuilder.add_tree_item(init_item, "Number of outbound streams", str(num_out))
            TreeBuilder.add_tree_item(init_item, "Number of inbound streams", str(num_in))
            TreeBuilder.add_tree_item(init_item, "Initial TSN", str(getattr(chunk, 'initial_tsn', 0)))

        except Exception as e:
            error_item = QTreeWidgetItem([f"{chunk_name} chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_generic_chunk(chunk, parent):
        """添加通用Scapy SCTP chunk"""
        try:
            chunk_type_name = chunk.__class__.__name__
            # 提取chunk类型名称（去掉SCTPChunk_前缀）
            if chunk_type_name.startswith('SCTPChunk_'):
                display_name = chunk_type_name[10:].replace('_', ' ')
            else:
                display_name = chunk_type_name

            chunk_item = QTreeWidgetItem([f"{display_name} chunk"])
            parent.addChild(chunk_item)

            # 尝试获取chunk的字段
            for field in chunk.fields_desc:
                field_name = field.name
                field_value = getattr(chunk, field_name, None)
                if field_value is not None:
                    TreeBuilder.add_tree_item(chunk_item, field_name, str(field_value))

        except Exception as e:
            error_item = QTreeWidgetItem([f"Chunk (generic error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_heartbeat_chunk(chunk, parent, chunk_name):
        """添加Scapy解析的HEARTBEAT/HEARTBEAT ACK chunk"""
        try:
            chunk_item = QTreeWidgetItem([f"{chunk_name} chunk"])
            parent.addChild(chunk_item)
            TreeBuilder.add_tree_item(chunk_item, "Chunk type", chunk_name)
            TreeBuilder.add_tree_item(chunk_item, "Chunk flags", "0x00")

            # 尝试获取heartbeat信息
            if hasattr(chunk, 'fields'):
                for field_name, field_value in chunk.fields.items():
                    if isinstance(field_value, bytes):
                        if len(field_value) > 50:
                            TreeBuilder.add_tree_item(chunk_item, field_name, f"{field_value[:50].hex()}... ({len(field_value)} bytes)")
                        else:
                            TreeBuilder.add_tree_item(chunk_item, field_name, field_value.hex())
                    else:
                        TreeBuilder.add_tree_item(chunk_item, field_name, str(field_value))

        except Exception as e:
            error_item = QTreeWidgetItem([f"{chunk_name} chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_cookie_echo_chunk(chunk, parent):
        """添加Scapy解析的COOKIE ECHO chunk"""
        try:
            chunk_item = QTreeWidgetItem(["COOKIE ECHO chunk"])
            parent.addChild(chunk_item)
            TreeBuilder.add_tree_item(chunk_item, "Chunk type", "COOKIE ECHO (10)")
            TreeBuilder.add_tree_item(chunk_item, "Chunk flags", "0x00")

            # 尝试获取cookie数据
            if hasattr(chunk, 'fields'):
                for field_name, field_value in chunk.fields.items():
                    if isinstance(field_value, bytes):
                        if len(field_value) > 50:
                            TreeBuilder.add_tree_item(chunk_item, field_name, f"{field_value[:50].hex()}... ({len(field_value)} bytes)")
                        else:
                            TreeBuilder.add_tree_item(chunk_item, field_name, field_value.hex())
                    else:
                        TreeBuilder.add_tree_item(chunk_item, field_name, str(field_value))

        except Exception as e:
            error_item = QTreeWidgetItem([f"COOKIE ECHO chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_shutdown_chunk(chunk, parent):
        """添加Scapy解析的SHUTDOWN chunk"""
        try:
            cum_tsn = getattr(chunk, 'cum_tsn', 0)

            shutdown_item = QTreeWidgetItem([f"SHUTDOWN chunk (Cumulative TSN: {cum_tsn})"])
            parent.addChild(shutdown_item)
            TreeBuilder.add_tree_item(shutdown_item, "Chunk type", "SHUTDOWN (7)")
            TreeBuilder.add_tree_item(shutdown_item, "Chunk flags", "0x00")
            TreeBuilder.add_tree_item(shutdown_item, "Cumulative TSN ACK", str(cum_tsn))

        except Exception as e:
            error_item = QTreeWidgetItem([f"SHUTDOWN chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_error_chunk(chunk, parent):
        """添加Scapy解析的ERROR chunk"""
        try:
            chunk_item = QTreeWidgetItem(["ERROR chunk"])
            parent.addChild(chunk_item)
            TreeBuilder.add_tree_item(chunk_item, "Chunk type", "ERROR (9)")

            # 尝试获取error causes
            if hasattr(chunk, 'fields'):
                for field_name, field_value in chunk.fields.items():
                    if isinstance(field_value, bytes):
                        if len(field_value) > 50:
                            TreeBuilder.add_tree_item(chunk_item, field_name, f"{field_value[:50].hex()}... ({len(field_value)} bytes)")
                        else:
                            TreeBuilder.add_tree_item(chunk_item, field_name, field_value.hex())
                    else:
                        TreeBuilder.add_tree_item(chunk_item, field_name, str(field_value))

        except Exception as e:
            error_item = QTreeWidgetItem([f"ERROR chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_abort_chunk(chunk, parent):
        """添加Scapy解析的ABORT chunk"""
        try:
            chunk_item = QTreeWidgetItem(["ABORT chunk"])
            parent.addChild(chunk_item)
            TreeBuilder.add_tree_item(chunk_item, "Chunk type", "ABORT (6)")

            # 尝试获取abort flags和error causes
            if hasattr(chunk, 'fields'):
                for field_name, field_value in chunk.fields.items():
                    if isinstance(field_value, bytes):
                        if len(field_value) > 50:
                            TreeBuilder.add_tree_item(chunk_item, field_name, f"{field_value[:50].hex()}... ({len(field_value)} bytes)")
                        else:
                            TreeBuilder.add_tree_item(chunk_item, field_name, field_value.hex())
                    else:
                        TreeBuilder.add_tree_item(chunk_item, field_name, str(field_value))

        except Exception as e:
            error_item = QTreeWidgetItem([f"ABORT chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def _add_scapy_unknown_chunk(chunk, parent, chunk_class):
        """添加未知类型的Scapy SCTP chunk"""
        try:
            chunk_item = QTreeWidgetItem([f"Unknown chunk ({chunk_class})"])
            parent.addChild(chunk_item)
            TreeBuilder.add_tree_item(chunk_item, "Chunk type", chunk_class)

            # 显示所有字段
            if hasattr(chunk, 'fields'):
                for field_name, field_value in chunk.fields.items():
                    if isinstance(field_value, bytes):
                        if len(field_value) > 50:
                            TreeBuilder.add_tree_item(chunk_item, field_name, f"{field_value[:50].hex()}... ({len(field_value)} bytes)")
                        else:
                            TreeBuilder.add_tree_item(chunk_item, field_name, field_value.hex())
                    else:
                        TreeBuilder.add_tree_item(chunk_item, field_name, str(field_value))

        except Exception as e:
            error_item = QTreeWidgetItem([f"Unknown chunk (error): {str(e)[:50]}"])
            parent.addChild(error_item)

    @staticmethod
    def add_icmp_layer(packet, tree):
        """添加ICMP层"""
        icmp = packet[ICMP]
        item = QTreeWidgetItem([f"Internet Control Message Protocol"])
        item.setForeground(0, QBrush(QColor("#dc2626")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)
        TreeBuilder.add_tree_item(item, "Type", str(icmp.type))
        TreeBuilder.add_tree_item(item, "Code", str(icmp.code))
        TreeBuilder.add_tree_item(item, "Checksum", f"0x{icmp.chksum:04x}")
        tree.addTopLevelItem(item)

    @staticmethod
    def add_arp_layer(packet, tree):
        """添加ARP层"""
        arp = packet[ARP]
        item = QTreeWidgetItem([f"Address Resolution Protocol"])
        item.setForeground(0, QBrush(QColor("#d97706")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)
        TreeBuilder.add_tree_item(item, "Hardware type", str(arp.hwtype))
        TreeBuilder.add_tree_item(item, "Protocol type", f"0x{arp.ptype:04x}")
        TreeBuilder.add_tree_item(item, "Opcode", str(arp.op))
        TreeBuilder.add_tree_item(item, "Sender MAC address", arp.hwsrc)
        TreeBuilder.add_tree_item(item, "Sender IP address", arp.psrc)
        TreeBuilder.add_tree_item(item, "Target MAC address", arp.hwdst)
        TreeBuilder.add_tree_item(item, "Target IP address", arp.pdst)
        tree.addTopLevelItem(item)

    @staticmethod
    def add_data_layer(packet, tree):
        """添加数据层 - 尝试解码各种协议"""
        raw = packet[Raw]
        data = raw.load

        # 检测并解析应用层协议
        protocol_item = TreeBuilder._detect_and_parse_protocol(packet, data, tree)

        if not protocol_item:
            # 未识别的协议，显示原始数据
            item = QTreeWidgetItem(["Data"])
            TreeBuilder.add_tree_item(item, "Length", f"{len(data)} bytes")
            TreeBuilder.add_data_hex(item, data)
            tree.addTopLevelItem(item)

    @staticmethod
    def _detect_and_parse_protocol(packet, data, tree):
        """检测并解析应用层协议"""
        tcp = packet[TCP] if TCP in packet else None
        udp = packet[UDP] if UDP in packet else None

        # 获取端口号
        sport = tcp.sport if tcp else (udp.sport if udp else 0)
        dport = tcp.dport if tcp else (udp.dport if udp else 0)

        # HTTP (80, 8080)
        if sport in [80, 8080] or dport in [80, 8080]:
            return TreeBuilder._parse_http(data, tree)

        # HTTPS/TLS (443)
        if sport == 443 or dport == 443:
            return TreeBuilder._parse_tls(data, tree)

        # DNS (53)
        if sport == 53 or dport == 53:
            return TreeBuilder._parse_dns(data, tree)

        # SSH (22)
        if sport == 22 or dport == 22:
            return TreeBuilder._parse_ssh(data, tree)

        # FTP (20, 21)
        if sport in [20, 21] or dport in [20, 21]:
            return TreeBuilder._parse_ftp(data, tree)

        # SMTP (25)
        if sport == 25 or dport == 25:
            return TreeBuilder._parse_smtp(data, tree)

        # DHCP (67, 68) - 使用UDP
        if (sport in [67, 68] or dport in [67, 68]) and udp:
            return TreeBuilder._parse_dhcp(data, tree)

        return None

    @staticmethod
    def _parse_http(data, tree):
        """解析HTTP协议"""
        try:
            text = data.decode('utf-8', errors='ignore')
            lines = text.split('\r\n')

            if lines and ('HTTP/' in lines[0] or lines[0].startswith(('GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE'))):
                item = QTreeWidgetItem(["Hypertext Transfer Protocol"])
                item.setForeground(0, QBrush(QColor("#059669")))
                font = item.font(0)
                font.setBold(True)
                item.setFont(0, font)

                # 请求/响应行
                if lines:
                    TreeBuilder.add_tree_item(item, "Request/Response Line", lines[0].strip())

                # Headers
                for line in lines[1:]:
                    line = line.strip()
                    if line and ':' in line:
                        parts = line.split(':', 1)
                        if len(parts) == 2:
                            TreeBuilder.add_tree_item(item, parts[0].strip(), parts[1].strip())

                # Body
                if '\r\n\r\n' in text:
                    body = text.split('\r\n\r\n', 1)[1]
                    if body.strip():
                        TreeBuilder.add_tree_item(item, "Body", body[:200] + "..." if len(body) > 200 else body)

                tree.addTopLevelItem(item)
                return item
        except:
            pass
        return None

    @staticmethod
    def _parse_tls(data, tree):
        """解析TLS/SSL协议"""
        if len(data) < 5:
            return None

        # TLS记录头: content_type(1) + version(2) + length(2)
        content_type = data[0]
        version = (data[1] << 8) | data[2]
        length = (data[3] << 8) | data[4]

        content_types = {
            20: 'Change Cipher Spec',
            21: 'Alert',
            22: 'Handshake',
            23: 'Application Data',
            24: 'Heartbeat'
        }

        versions = {
            0x0300: 'SSL 3.0',
            0x0301: 'TLS 1.0',
            0x0302: 'TLS 1.1',
            0x0303: 'TLS 1.2',
            0x0304: 'TLS 1.3'
        }

        if content_type in content_types:
            item = QTreeWidgetItem(["Transport Layer Security"])
            item.setForeground(0, QBrush(QColor("#0891b2")))
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)

            TreeBuilder.add_tree_item(item, "Content Type", f"{content_types[content_type]} ({content_type})")
            if version in versions:
                TreeBuilder.add_tree_item(item, "Version", versions[version])
            TreeBuilder.add_tree_item(item, "Length", f"{length} bytes")

            # 解析握手消息
            if content_type == 22 and len(data) > 5:
                TreeBuilder._parse_tls_handshake(data[5:], item)

            tree.addTopLevelItem(item)
            return item
        return None

    @staticmethod
    def _parse_tls_handshake(data, parent):
        """解析TLS握手消息"""
        if len(data) < 4:
            return

        msg_type = data[0]
        msg_length = (data[1] << 16) | (data[2] << 8) | data[3]

        handshake_types = {
            0: 'Hello Request',
            1: 'Client Hello',
            2: 'Server Hello',
            11: 'Certificate',
            12: 'Server Key Exchange',
            13: 'Certificate Request',
            14: 'Server Hello Done',
            15: 'Certificate Verify',
            16: 'Client Key Exchange',
            20: 'Finished'
        }

        if msg_type in handshake_types:
            handshake_item = TreeBuilder.add_tree_item(parent, "Handshake Protocol", handshake_types[msg_type])
            TreeBuilder.add_tree_item(handshake_item, "Message Type", f"{handshake_types[msg_type]} ({msg_type})")
            TreeBuilder.add_tree_item(handshake_item, "Length", f"{msg_length} bytes")

    @staticmethod
    def _parse_dns(data, tree):
        """解析DNS协议"""
        if len(data) < 12:
            return None

        item = QTreeWidgetItem(["Domain Name System"])
        item.setForeground(0, QBrush(QColor("#7c3aed")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)

        # DNS头部
        transaction_id = (data[0] << 8) | data[1]
        flags = (data[2] << 8) | data[3]
        questions = (data[4] << 8) | data[5]
        answer_rrs = (data[6] << 8) | data[7]
        authority_rrs = (data[8] << 8) | data[9]
        additional_rrs = (data[10] << 8) | data[11]

        TreeBuilder.add_tree_item(item, "Transaction ID", f"0x{transaction_id:04x}")

        flags_item = TreeBuilder.add_tree_item(item, "Flags", f"0x{flags:04x}")
        TreeBuilder.add_tree_item(flags_item, ".... ..1. = Response", "True" if flags & 0x8000 else "False")
        TreeBuilder.add_tree_item(flags_item, ".... ...0 = Opcode", f"{(flags >> 11) & 0xf}")
        TreeBuilder.add_tree_item(flags_item, ".... ..1. = Authoritative", "True" if flags & 0x0400 else "False")
        TreeBuilder.add_tree_item(flags_item, ".... .1.. = Truncated", "True" if flags & 0x0200 else "False")
        TreeBuilder.add_tree_item(flags_item, ".... 1... = Recursion desired", "True" if flags & 0x0100 else "False")
        TreeBuilder.add_tree_item(flags_item, "...1 .... = Recursion available", "True" if flags & 0x0080 else "False")

        TreeBuilder.add_tree_item(item, "Questions", str(questions))
        TreeBuilder.add_tree_item(item, "Answer RRs", str(answer_rrs))
        TreeBuilder.add_tree_item(item, "Authority RRs", str(authority_rrs))
        TreeBuilder.add_tree_item(item, "Additional RRs", str(additional_rrs))

        tree.addTopLevelItem(item)
        return item

    @staticmethod
    def _parse_ssh(data, tree):
        """解析SSH协议"""
        if len(data) < 4:
            return None

        # SSH协议识别字符串
        if data.startswith(b'SSH-'):
            item = QTreeWidgetItem(["Secure Shell"])
            item.setForeground(0, QBrush(QColor("#ea580c")))
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)

            try:
                banner = data.decode('ascii', errors='ignore').split('\r\n')[0]
                TreeBuilder.add_tree_item(item, "Protocol Version", banner)
            except:
                pass

            tree.addTopLevelItem(item)
            return item

        # SSH二进制消息
        packet_length = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3]
        if packet_length > 0 and packet_length < 1000000 and len(data) >= packet_length + 4:
            item = QTreeWidgetItem(["Secure Shell"])
            item.setForeground(0, QBrush(QColor("#ea580c")))
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)

            padding_length = data[4]
            msg_code = data[5] if len(data) > 5 else 0

            message_types = {
                1: 'SSH_MSG_DISCONNECT',
                2: 'SSH_MSG_IGNORE',
                3: 'SSH_MSG_UNIMPLEMENTED',
                4: 'SSH_MSG_DEBUG',
                5: 'SSH_MSG_SERVICE_REQUEST',
                6: 'SSH_MSG_SERVICE_ACCEPT',
                20: 'SSH_MSG_KEXINIT',
                30: 'SSH_MSG_NEWKEYS',
                50: 'SSH_MSG_USERAUTH_REQUEST',
                51: 'SSH_MSG_USERAUTH_FAILURE',
                52: 'SSH_MSG_USERAUTH_SUCCESS',
                90: 'SSH_MSG_CHANNEL_OPEN',
                91: 'SSH_MSG_CHANNEL_OPEN_CONFIRMATION',
                92: 'SSH_MSG_CHANNEL_DATA',
                93: 'SSH_MSG_CHANNEL_CLOSE',
                94: 'SSH_MSG_CHANNEL_EOF',
                95: 'SSH_MSG_CHANNEL_REQUEST'
            }

            TreeBuilder.add_tree_item(item, "Packet Length", str(packet_length))
            TreeBuilder.add_tree_item(item, "Padding Length", str(padding_length))
            TreeBuilder.add_tree_item(item, "Message Code", f"{message_types.get(msg_code, f'Unknown ({msg_code})')}")

            tree.addTopLevelItem(item)
            return item

        return None

    @staticmethod
    def _parse_ftp(data, tree):
        """解析FTP协议"""
        try:
            text = data.decode('ascii', errors='ignore').strip()
            if not text:
                return None

            item = QTreeWidgetItem(["File Transfer Protocol"])
            item.setForeground(0, QBrush(QColor("#0891b2")))
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)

            lines = text.split('\r\n')
            for line in lines[:5]:  # 只显示前5行
                line = line.strip()
                if line:
                    if line.startswith(('USER', 'PASS', 'LIST', 'RETR', 'STOR', 'CWD', 'PWD', 'QUIT', 'PORT', 'PASV')):
                        TreeBuilder.add_tree_item(item, "Command", line)
                    elif line.startswith(('220', '230', '331', '226', '250', '550')):
                        TreeBuilder.add_tree_item(item, "Response", line)
                    else:
                        TreeBuilder.add_tree_item(item, "Data", line[:100])

            tree.addTopLevelItem(item)
            return item
        except:
            pass
        return None

    @staticmethod
    def _parse_smtp(data, tree):
        """解析SMTP协议"""
        try:
            text = data.decode('ascii', errors='ignore').strip()
            if not text:
                return None

            item = QTreeWidgetItem(["Simple Mail Transfer Protocol"])
            item.setForeground(0, QBrush(QColor("#d97706")))
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)

            lines = text.split('\r\n')
            for line in lines[:10]:  # 只显示前10行
                line = line.strip()
                if line:
                    TreeBuilder.add_tree_item(item, "SMTP Line", line[:200])

            tree.addTopLevelItem(item)
            return item
        except:
            pass
        return None

    @staticmethod
    def _parse_dhcp(data, tree):
        """解析DHCP协议"""
        if len(data) < 240:
            return None

        item = QTreeWidgetItem(["Dynamic Host Configuration Protocol"])
        item.setForeground(0, QBrush(QColor("#059669")))
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)

        # DHCP消息类型
        msg_type = data[0] if len(data) > 0 else 0
        msg_types = {
            1: 'Discover',
            2: 'Offer',
            3: 'Request',
            4: 'Decline',
            5: 'Ack',
            6: 'Nack',
            7: 'Release',
            8: 'Inform'
        }

        TreeBuilder.add_tree_item(item, "Message Type", msg_types.get(msg_type, f'Unknown ({msg_type})'))

        # 硬件地址
        if len(data) > 28:
            hw_addr = ':'.join(f'{b:02x}' for b in data[28:34])
            TreeBuilder.add_tree_item(item, "Client MAC Address", hw_addr)

        # 事务ID
        if len(data) > 8:
            xid = (data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7]
            TreeBuilder.add_tree_item(item, "Transaction ID", f"0x{xid:08x}")

        tree.addTopLevelItem(item)
        return item

    @staticmethod
    def add_data_hex(parent, data):
        """添加十六进制数据显示"""
        hex_data = data.hex()
        ascii_data = ''

        for byte in data:
            if 32 <= byte < 127:
                ascii_data += chr(byte)
            else:
                ascii_data += '.'

        # 格式化显示
        formatted = ''
        for i in range(0, min(len(data), 256), 16):
            # 偏移量
            formatted += f'{i:04x}  '

            # 十六进制
            hex_part = ''
            for j in range(16):
                if i + j < len(data):
                    hex_part += f'{data[i + j]:02x} '
                    if j == 7:
                        hex_part += ' '
                else:
                    hex_part += '   '
            formatted += hex_part + ' '

            # ASCII
            ascii_part = ''
            for j in range(16):
                if i + j < len(data):
                    byte = data[i + j]
                    ascii_part += chr(byte) if 32 <= byte < 127 else '.'
            formatted += '|' + ascii_part + '|\n'

        if len(data) > 256:
            formatted += f'... (showing first 256 of {len(data)} bytes)'

        TreeBuilder.add_tree_item(parent, "Data", formatted.strip())
