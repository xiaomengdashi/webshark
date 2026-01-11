#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
使用PyQt显示Wireshark文本格式的树状结构
"""

import sys
import os
import re
from PyQt5.QtWidgets import (QApplication, QMainWindow, QTreeWidget, QTreeWidgetItem, QWidget,
                             QVBoxLayout, QHBoxLayout, QPushButton, QFileDialog,
                             QSplitter, QTextEdit, QLabel, QLineEdit, QMenu, QAction, QMessageBox)
from PyQt5.QtCore import Qt, QPoint
from PyQt5.QtGui import QFont, QBrush, QColor


class WiresharkViewer(QMainWindow):
    """Wireshark文本格式查看器"""

    def __init__(self):
        super().__init__()
        self.current_file = None
        self.init_ui()

    def init_ui(self):
        """初始化UI"""
        self.setWindowTitle("Wireshark 数据包查看器")
        self.setGeometry(100, 100, 1400, 800)

        # 主窗口部件
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)

        # 顶部工具栏
        toolbar = QHBoxLayout()

        self.file_label = QLabel("文件: 无")
        self.file_label.setStyleSheet("color: #666;")
        toolbar.addWidget(self.file_label)

        toolbar.addStretch()

        self.open_btn = QPushButton("打开文件")
        self.open_btn.clicked.connect(self.open_file)
        toolbar.addWidget(self.open_btn)

        self.search_label = QLabel("搜索:")
        toolbar.addWidget(self.search_label)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("输入关键字搜索...")
        self.search_input.returnPressed.connect(self.search)
        self.search_input.setMaximumWidth(300)
        toolbar.addWidget(self.search_input)

        self.search_btn = QPushButton("搜索")
        self.search_btn.clicked.connect(self.search)
        toolbar.addWidget(self.search_btn)

        layout.addLayout(toolbar)

        # 分割器：左侧树，右侧详情
        splitter = QSplitter(Qt.Horizontal)

        # 左侧树状视图
        self.tree = QTreeWidget()
        self.tree.setHeaderLabel("数据包树状结构")
        self.tree.setColumnCount(1)
        self.tree.itemClicked.connect(self.on_tree_item_clicked)
        self.tree.itemExpanded.connect(self.on_item_expanded)
        self.tree.itemCollapsed.connect(self.on_item_collapsed)
        # 启用右键菜单
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self.show_context_menu)
        splitter.addWidget(self.tree)

        # 右侧详情视图
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)

        self.detail_label = QLabel("详细信息")
        self.detail_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        right_layout.addWidget(self.detail_label)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFont(QFont("Consolas", 10))
        right_layout.addWidget(self.detail_text)

        splitter.addWidget(right_panel)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)

        layout.addWidget(splitter)

        # 状态栏
        self.statusBar().showMessage("就绪")

    def open_file(self):
        """打开文件"""
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "打开Wireshark文本文件",
            "",
            "文本文件 (*.txt);;所有文件 (*)"
        )

        if file_path:
            self.load_file(file_path)

    def load_file(self, file_path):
        """加载文件"""
        self.current_file = file_path
        self.file_label.setText(f"文件: {os.path.basename(file_path)}")

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()

            print(f"[DEBUG] 读取了 {len(lines)} 行")

            self.parse_and_display(lines)
            self.statusBar().showMessage(f"已加载: {os.path.basename(file_path)} ({len(lines)} 行)")

        except FileNotFoundError:
            QMessageBox.critical(self, "错误", f"文件不存在:\n{file_path}")
            self.statusBar().showMessage("加载失败: 文件不存在")
        except UnicodeDecodeError:
            QMessageBox.critical(self, "错误", f"文件编码错误，请确保文件是UTF-8编码:\n{file_path}")
            self.statusBar().showMessage("加载失败: 编码错误")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"加载文件失败:\n{str(e)}")
            self.statusBar().showMessage(f"加载失败: {str(e)}")

    def get_indent_level(self, line):
        """获取行的缩进级别"""
        stripped = line.lstrip()
        if not stripped:
            return -1  # 空行

        # 计算前面的空格数（每4个空格一级）
        spaces = len(line) - len(stripped)
        return spaces // 4

    def parse_and_display(self, lines):
        """解析并显示树状结构"""
        self.tree.clear()

        # 用于跟踪每一层级的最后一个节点
        # stack[level] = TreeNode
        stack = {}  # {level: QTreeWidgetItem}
        root_items = []

        for line_num, line in enumerate(lines):
            line = line.rstrip('\n\r')
            if not line.strip():
                continue

            level = self.get_indent_level(line)
            text = line.strip()

            # 创建树节点
            if level == 0:
                # 根节点（Frame, 协议层名称等）
                item = self.create_tree_item(text, line_num)
                self.tree.addTopLevelItem(item)
                # 清空之前的stack
                stack = {0: item}
            else:
                # 子节点
                parent = stack.get(level - 1)
                if parent:
                    item = self.create_tree_item(text, line_num)
                    parent.addChild(item)
                    stack[level] = item

        # 默认全部折叠

    def create_tree_item(self, text, line_num):
        """创建树节点项"""
        # 尝试解析是否有 "key: value" 格式
        if ':' in text and not text.startswith('['):
            parts = text.split(':', 1)
            if len(parts) == 2:
                key = parts[0].strip()
                value = parts[1].strip()

                # 设置不同颜色
                item = QTreeWidgetItem()
                item.setText(0, f"{key}: {value}")
                item.setData(0, Qt.UserRole, {'text': text, 'line': line_num, 'key': key, 'value': value})

                # 根据类型设置颜色
                if self.is_protocol_name(key):
                    item.setForeground(0, QBrush(QColor("#000080")))  # 深蓝色
                elif self.is_field_name(key):
                    item.setForeground(0, QBrush(QColor("#008000")))  # 深绿色
                elif self.is_value_info(value):
                    item.setForeground(0, QBrush(QColor("#800080")))  # 紫色

                return item

        # 普通文本
        item = QTreeWidgetItem()
        item.setText(0, text)
        item.setData(0, Qt.UserRole, {'text': text, 'line': line_num})

        # Frame 标题用蓝色
        if text.startswith('Frame '):
            item.setForeground(0, QBrush(QColor("#0000FF")))

        return item

    def is_protocol_name(self, text):
        """判断是否是协议名称"""
        protocol_keywords = [
            'Linux cooked capture', 'Internet Protocol', 'Transmission Control',
            'User Datagram', 'Stream Control Transmission', 'Ethernet',
            'Address Resolution', 'Internet Control Message', 'NG Application',
            'Non-Access-Stratum'
        ]
        return any(kw in text for kw in protocol_keywords)

    def is_field_name(self, text):
        """判断是否是字段名"""
        # 常见字段名模式
        field_patterns = [
            r'^[A-Z][a-z]+ [A-Z][a-z]+:',  # 如 "Source Address:", "Destination Port:"
            r'^[a-z]+ [a-z]+ [a-z]+:',  # 如 "Time to Live:"
            r'^[A-Z-]+:$'  # 如 "DSCP:", "ECN:"
        ]
        for pattern in field_patterns:
            if re.match(pattern, text + ':'):
                return True
        return False

    def is_value_info(self, text):
        """判断是否是值信息"""
        return text.startswith('[') or '=' in text

    def on_tree_item_clicked(self, item, column):
        """树节点点击事件"""
        data = item.data(0, Qt.UserRole)
        if data:
            text = data.get('text', '')
            line = data.get('line', 0)

            # 构建详情信息
            detail = f"行号: {line + 1}\n\n"
            detail += text

            # 显示子节点信息
            child_count = item.childCount()
            if child_count > 0:
                detail += f"\n\n包含 {child_count} 个子项"

            self.detail_text.setText(detail)

    def on_item_expanded(self, item):
        """节点展开事件"""
        pass

    def on_item_collapsed(self, item):
        """节点折叠事件"""
        pass

    def search(self):
        """搜索功能"""
        keyword = self.search_input.text().strip()
        if not keyword:
            return

        # 清除之前的选中状态
        self.tree.setCurrentItem(None)

        # 递归搜索
        found_items = []
        self.search_recursive(self.tree.invisibleRootItem(), keyword.lower(), found_items)

        if found_items:
            # 展开到第一个匹配项的路径并选中
            first_item = found_items[0]
            self.expand_to_item(first_item)
            self.tree.setCurrentItem(first_item)
            self.statusBar().showMessage(f"找到 {len(found_items)} 个匹配项")
        else:
            self.statusBar().showMessage(f"未找到 '{keyword}'")

    def search_recursive(self, item, keyword, found_items):
        """递归搜索"""
        for i in range(item.childCount()):
            child = item.child(i)
            text = child.text(0).lower()

            if keyword in text:
                found_items.append(child)

            # 继续搜索子节点
            if child.childCount() > 0:
                self.search_recursive(child, keyword, found_items)

    def expand_to_item(self, item):
        """展开到指定节点的路径"""
        parent = item.parent()
        while parent:
            parent.setExpanded(True)
            parent = parent.parent()

    def show_context_menu(self, pos: QPoint):
        """显示右键菜单"""
        item = self.tree.itemAt(pos)
        if not item:
            return

        menu = QMenu(self)

        # 检查是否有子节点
        has_children = item.childCount() > 0

        if has_children:
            # 有子节点时显示展开/折叠选项
            expand_action = QAction("全部展开", self)
            expand_action.triggered.connect(lambda: self.expand_all_children(item))
            menu.addAction(expand_action)

            collapse_action = QAction("全部折叠", self)
            collapse_action.triggered.connect(lambda: self.collapse_all_children(item))
            menu.addAction(collapse_action)
        else:
            # 没有子节点
            no_child_action = QAction("(无子节点)", self)
            no_child_action.setEnabled(False)
            menu.addAction(no_child_action)

        menu.addSeparator()

        # 始终可用的选项
        expand_path_action = QAction("展开路径", self)
        expand_path_action.triggered.connect(lambda: self.expand_to_item(item))
        menu.addAction(expand_path_action)

        # 显示菜单
        menu.exec_(self.tree.mapToGlobal(pos))

    def expand_all_children(self, item):
        """递归展开所有子节点"""
        item.setExpanded(True)
        for i in range(item.childCount()):
            child = item.child(i)
            self.expand_all_children(child)

        # 更新状态栏
        child_count = self.count_all_children(item)
        self.statusBar().showMessage(f"已展开节点及其 {child_count} 个子节点")

    def collapse_all_children(self, item):
        """递归折叠所有子节点"""
        for i in range(item.childCount()):
            child = item.child(i)
            self.collapse_all_children(child)
        item.setExpanded(False)

        # 更新状态栏
        child_count = self.count_all_children(item)
        self.statusBar().showMessage(f"已折叠节点及其 {child_count} 个子节点")

    def count_all_children(self, item) -> int:
        """递归统计所有子节点数量"""
        count = 0
        for i in range(item.childCount()):
            child = item.child(i)
            count += 1
            count += self.count_all_children(child)
        return count


def main():
    app = QApplication(sys.argv)
    viewer = WiresharkViewer()

    # 如果命令行指定了文件，直接加载
    if len(sys.argv) > 1:
        viewer.load_file(sys.argv[1])

    viewer.show()
    sys.exit(app.exec_())


if __name__ == '__main__':
    main()
