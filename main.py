#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
PCAP文件查看器 - 主程序
"""

import sys
import os
from datetime import datetime
from PyQt6.QtWidgets import (QApplication, QMainWindow, QTableWidget, QTreeWidget,
                             QTreeWidgetItem, QTableWidgetItem, QWidget, QVBoxLayout, QHBoxLayout,
                             QPushButton, QFileDialog, QSplitter, QTextEdit,
                             QLabel, QMenu, QMessageBox, QAbstractItemView)
from PyQt6.QtCore import Qt, QPoint
from PyQt6.QtGui import QFont, QBrush, QAction

from scapy.all import rdpcap, TCP, UDP, IP, IPv6, Ether, ICMP, ARP, SCTP, Raw

# 导入样式和解析器
from src.styles import STYLESHEET, get_protocol_color
from src.parsers import ProtocolParser, TreeBuilder
from src.protocol import add_ngap_layer


class PcapViewer(QMainWindow):
    """PCAP文件查看器"""

    def __init__(self):
        super().__init__()
        self.packets = []
        self.current_pcap_file = None
        self.parser = ProtocolParser()
        self.tree_builder = TreeBuilder()
        # 记录用户展开的协议层级 (协议名 -> 展开深度)
        self.expanded_protocols = {}
        self.init_ui()

    def init_ui(self):
        """初始化UI"""
        self.setWindowTitle("PCAP 数据包分析器")
        self.setGeometry(100, 100, 1600, 900)
        self.setStyleSheet(STYLESHEET)

        # 主窗口部件
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)

        # 顶部工具栏
        toolbar = QHBoxLayout()
        self.file_label = QLabel("文件: 无")
        toolbar.addWidget(self.file_label)
        toolbar.addStretch()

        self.open_btn = QPushButton("打开PCAP文件")
        self.open_btn.clicked.connect(self.open_pcap_file)
        toolbar.addWidget(self.open_btn)

        self.packet_count_label = QLabel("包数: 0")
        toolbar.addWidget(self.packet_count_label)
        layout.addLayout(toolbar)

        # 分割器
        splitter = QSplitter(Qt.Orientation.Vertical)

        # 上部：包列表表格
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels(["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.itemClicked.connect(self.on_packet_selected)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_table_context_menu)
        splitter.addWidget(self.table)

        # 下部：分割为左右两部分
        bottom_splitter = QSplitter(Qt.Orientation.Horizontal)

        # 左下：树状详情
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        self.tree_label = QLabel("数据包详情")
        self.tree_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        left_layout.addWidget(self.tree_label)

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(1)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self.show_tree_context_menu)
        # 监听树控件展开/折叠事件，记住用户的展开偏好
        self.tree.itemExpanded.connect(self.on_tree_item_expanded)
        self.tree.itemCollapsed.connect(self.on_tree_item_collapsed)
        left_layout.addWidget(self.tree)
        bottom_splitter.addWidget(left_panel)

        # 右下：详细信息
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        self.detail_label = QLabel("字段详情")
        self.detail_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        right_layout.addWidget(self.detail_label)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFont(QFont("Consolas", 10))
        right_layout.addWidget(self.detail_text)
        bottom_splitter.addWidget(right_panel)

        splitter.addWidget(bottom_splitter)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter)

        # 状态栏
        self.statusBar().showMessage("就绪")

    def open_pcap_file(self):
        """打开PCAP文件"""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "打开PCAP文件", "", "PCAP文件 (*.pcap *.cap);;所有文件 (*)"
        )
        if file_path:
            self.load_pcap_file(file_path)

    def load_pcap_file(self, file_path):
        """加载PCAP文件"""
        self.current_pcap_file = file_path
        self.file_label.setText(f"文件: {os.path.basename(file_path)}")

        try:
            self.packets = rdpcap(file_path)
            self.populate_packet_table()
            self.statusBar().showMessage(f"已加载: {os.path.basename(file_path)} ({len(self.packets)} 个包)")
        except FileNotFoundError:
            QMessageBox.critical(self, "错误", f"文件不存在:\n{file_path}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载PCAP文件失败:\n{str(e)}")

    def populate_packet_table(self):
        """填充包列表表格"""
        self.table.setRowCount(0)
        self.packet_count_label.setText(f"包数: {len(self.packets)}")

        for idx, packet in enumerate(self.packets):
            no = idx + 1
            time = self._format_time(packet.time)
            src = self.parser.get_source(packet)
            dst = self.parser.get_destination(packet)
            protocol = self.parser.get_protocol_name(packet)
            length = len(packet)
            info = self.parser.get_info(packet)

            self.table.insertRow(idx)

            item_no = QTableWidgetItem(str(no))
            item_no.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.table.setItem(idx, 0, item_no)

            item_time = QTableWidgetItem(time)
            self.table.setItem(idx, 1, item_time)

            item_src = QTableWidgetItem(src)
            self.table.setItem(idx, 2, item_src)

            item_dst = QTableWidgetItem(dst)
            self.table.setItem(idx, 3, item_dst)

            item_proto = QTableWidgetItem(protocol)
            self.table.setItem(idx, 4, item_proto)

            item_len = QTableWidgetItem(f"{length}")
            item_len.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.table.setItem(idx, 5, item_len)

            item_info = QTableWidgetItem(info)
            self.table.setItem(idx, 6, item_info)

            self._colorize_row(idx, protocol)

        self.table.resizeColumnsToContents()

    def _format_time(self, timestamp):
        """格式化时间"""
        try:
            dt = datetime.fromtimestamp(float(timestamp))
            return dt.strftime("%Y/%m/%d %H:%M:%S")
        except:
            return str(timestamp)

    def _colorize_row(self, row, protocol):
        """根据协议为行着色"""
        color = get_protocol_color(protocol)
        if color:
            for col in range(7):
                item = self.table.item(row, col)
                if item:
                    item.setForeground(QBrush(color))

    def on_packet_selected(self, item):
        """选中包时显示详情"""
        if not item:
            return
        row = item.row()
        if row < len(self.packets):
            packet = self.packets[row]
            self.show_packet_details(packet, row)

    def show_packet_details(self, packet, packet_num):
        """显示包详情"""
        self.tree.clear()

        # Frame 层
        frame_item = QTreeWidgetItem(["Frame " + str(packet_num + 1)])
        TreeBuilder.add_tree_item(frame_item, "Length", f"{len(packet)} bytes")
        time_str = datetime.fromtimestamp(float(packet.time)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        TreeBuilder.add_tree_item(frame_item, "Arrival Time", time_str)
        protocols = self.parser.get_protocols(packet)
        TreeBuilder.add_tree_item(frame_item, "Protocols", ":".join(protocols))
        self.tree.addTopLevelItem(frame_item)

        # 协议层 - 记录每个协议层的TreeWidgetItem
        protocol_items = {}

        if Ether in packet:
            TreeBuilder.add_ethernet_layer(packet, self.tree)
            protocol_items["Ethernet"] = self.tree.topLevelItem(1)  # Frame之后是Ethernet
        if IP in packet:
            TreeBuilder.add_ip_layer(packet, self.tree)
            protocol_items["IP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
        elif IPv6 in packet:
            TreeBuilder.add_ipv6_layer(packet, self.tree)
            protocol_items["IPv6"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)

        if TCP in packet:
            TreeBuilder.add_tcp_layer(packet, self.tree)
            protocol_items["TCP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
        elif UDP in packet:
            TreeBuilder.add_udp_layer(packet, self.tree)
            protocol_items["UDP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
        elif SCTP in packet:
            ngap_data = TreeBuilder.add_sctp_layer(packet, self.tree)
            protocol_items["SCTP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
            # 如果有NGAP数据，作为独立的应用层添加
            if ngap_data:
                payload_data, ppid = ngap_data
                add_ngap_layer(payload_data, self.tree)
                protocol_items["NGAP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
        elif ICMP in packet:
            TreeBuilder.add_icmp_layer(packet, self.tree)
            protocol_items["ICMP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
        elif ARP in packet:
            TreeBuilder.add_arp_layer(packet, self.tree)
            protocol_items["ARP"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)

        # 数据层解析（SCTP已经在层内解析了chunks，不再单独显示Data层）
        if Raw in packet and SCTP not in packet:
            TreeBuilder.add_data_layer(packet, self.tree)
            protocol_items["Data"] = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)

        # 根据用户之前的展开偏好，自动展开相应的协议层
        self._apply_expanded_state(protocol_items)

    def on_tree_item_expanded(self, item):
        """当树节点展开时记录"""
        protocol_name = self._get_protocol_name_from_item(item)
        if protocol_name:
            self.expanded_protocols[protocol_name] = True

    def on_tree_item_collapsed(self, item):
        """当树节点折叠时记录"""
        protocol_name = self._get_protocol_name_from_item(item)
        if protocol_name:
            self.expanded_protocols[protocol_name] = False

    def _get_protocol_name_from_item(self, item):
        """从树节点获取协议名称"""
        if not item:
            return None

        text = item.text(0)

        # 映射节点文本到协议名称
        protocol_map = {
            "Frame": "Frame",
            "Ethernet": "Ethernet",
            "Internet Protocol": "IP",
            "Internet Protocol Version 4": "IP",
            "Internet Protocol Version 6": "IPv6",
            "Transmission Control Protocol": "TCP",
            "User Datagram Protocol": "UDP",
            "Stream Control Transmission Protocol": "SCTP",
            "Internet Control Message Protocol": "ICMP",
            "Address Resolution Protocol": "ARP",
            "Hypertext Transfer Protocol": "HTTP",
            "Transport Layer Security": "TLS",
            "Domain Name System": "DNS",
            "Secure Shell": "SSH",
            "File Transfer Protocol": "FTP",
            "Simple Mail Transfer Protocol": "SMTP",
            "Dynamic Host Configuration Protocol": "DHCP",
            "Data": "Data",
            "NG Application Protocol": "NGAP"
        }

        for key, protocol in protocol_map.items():
            if key in text:
                return protocol

        return None

    def _apply_expanded_state(self, protocol_items):
        """应用用户记住的展开状态"""
        for protocol_name, item in protocol_items.items():
            if item and protocol_name in self.expanded_protocols:
                if self.expanded_protocols[protocol_name]:
                    item.setExpanded(True)
                else:
                    item.setExpanded(False)

    def show_tree_context_menu(self, pos: QPoint):
        """显示树右键菜单"""
        item = self.tree.itemAt(pos)
        if not item:
            return

        menu = QMenu(self)
        has_children = item.childCount() > 0

        if has_children:
            expand_action = QAction("全部展开", self)
            expand_action.triggered.connect(lambda: self.expand_all_children(item))
            menu.addAction(expand_action)
            collapse_action = QAction("全部折叠", self)
            collapse_action.triggered.connect(lambda: self.collapse_all_children(item))
            menu.addAction(collapse_action)
        else:
            no_child_action = QAction("(无子节点)", self)
            no_child_action.setEnabled(False)
            menu.addAction(no_child_action)

        menu.addSeparator()
        expand_path_action = QAction("展开路径", self)
        expand_path_action.triggered.connect(lambda: self.expand_to_item(item))
        menu.addAction(expand_path_action)

        menu.exec(self.tree.mapToGlobal(pos))

    def show_table_context_menu(self, pos: QPoint):
        """显示表格右键菜单"""
        item = self.table.itemAt(pos)
        if not item:
            return

        menu = QMenu(self)
        expand_action = QAction("查看详情", self)
        expand_action.triggered.connect(lambda: self.on_packet_selected(item))
        menu.addAction(expand_action)
        menu.exec(self.table.mapToGlobal(pos))

    def expand_all_children(self, item):
        """递归展开所有子节点"""
        item.setExpanded(True)
        for i in range(item.childCount()):
            child = item.child(i)
            self.expand_all_children(child)

    def collapse_all_children(self, item):
        """递归折叠所有子节点"""
        for i in range(item.childCount()):
            child = item.child(i)
            self.collapse_all_children(child)
        item.setExpanded(False)

    def expand_to_item(self, item):
        """展开到指定节点的路径"""
        parent = item.parent()
        while parent:
            parent.setExpanded(True)
            parent = parent.parent()


def main():
    app = QApplication(sys.argv)
    viewer = PcapViewer()

    if len(sys.argv) > 1:
        viewer.load_pcap_file(sys.argv[1])

    viewer.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
