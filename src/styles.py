#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
样式定义 - Tailwind风格
"""

STYLESHEET = """
    /* 全局样式 */
    QMainWindow {
        background-color: #f9fafb;
    }
    QWidget {
        background-color: #f9fafb;
        color: #1f2937;
        font-family: 'Segoe UI', 'Microsoft YaHei', sans-serif;
        font-size: 15px;
    }

    /* 工具栏样式 */
    QLabel {
        color: #6b7280;
        font-size: 15px;
        padding: 4px 8px;
    }
    QPushButton {
        background-color: #3b82f6;
        color: white;
        border: none;
        border-radius: 6px;
        padding: 10px 18px;
        font-size: 15px;
        font-weight: 500;
    }
    QPushButton:hover {
        background-color: #2563eb;
    }
    QPushButton:pressed {
        background-color: #1d4ed8;
    }

    /* 表格样式 */
    QTableWidget {
        background-color: white;
        border: 1px solid #e5e7eb;
        border-radius: 8px;
        gridline-color: #f3f4f6;
        selection-background-color: #dbeafe;
        alternate-background-color: #f9fafb;
        font-size: 14px;
    }
    QTableWidget::item {
        padding: 8px 10px;
        border: none;
    }
    QTableWidget::item:selected {
        background-color: #dbeafe;
        color: #1e40af;
    }
    QTableWidget::item:hover {
        background-color: #f3f4f6;
    }
    QHeaderView::section {
        background-color: #f3f4f6;
        color: #374151;
        padding: 10px 12px;
        border: none;
        border-right: 1px solid #e5e7eb;
        border-bottom: 1px solid #e5e7eb;
        font-weight: 600;
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    QHeaderView::section:first {
        border-top-left-radius: 8px;
    }
    QHeaderView::section:last {
        border-top-right-radius: 8px;
        border-right: none;
    }

    /* 树控件样式 */
    QTreeWidget {
        background-color: white;
        border: 1px solid #e5e7eb;
        border-radius: 8px;
        padding: 6px;
        font-size: 14px;
    }
    QTreeWidget::item {
        padding: 6px 10px;
        border-radius: 4px;
    }
    QTreeWidget::item:selected {
        background-color: #dbeafe;
        color: #1e40af;
    }
    QTreeWidget::item:hover {
        background-color: #f3f4f6;
    }

    /* 标题样式 */
    QTreeWidget::header,
    QTreeWidget QHeaderView {
        background-color: #f3f4f6;
        color: #374151;
        padding: 10px 12px;
        border: none;
        border-radius: 8px 8px 0 0;
        font-weight: 600;
    }

    /* 文本编辑框样式 */
    QTextEdit {
        background-color: #1e293b;
        color: #e2e8f0;
        border: 1px solid #e5e7eb;
        border-radius: 8px;
        padding: 14px;
        font-family: 'Consolas', 'Monaco', monospace;
        font-size: 14px;
    }

    /* 分割器样式 */
    QSplitter::handle {
        background-color: #e5e7eb;
    }
    QSplitter::handle:hover {
        background-color: #d1d5db;
    }
    QSplitter::handle:horizontal {
        width: 1px;
    }
    QSplitter::handle:vertical {
        height: 1px;
    }

    /* 菜单样式 */
    QMenu {
        background-color: white;
        border: 1px solid #e5e7eb;
        border-radius: 8px;
        padding: 4px;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
    }
    QMenu::item {
        padding: 8px 16px;
        border-radius: 4px;
    }
    QMenu::item:selected {
        background-color: #f3f4f6;
        color: #1f2937;
    }
    QMenu::separator {
        height: 1px;
        background-color: #e5e7eb;
        margin: 4px 8px;
    }

    /* 滚动条样式 */
    QScrollBar:vertical {
        background-color: #f3f4f6;
        width: 12px;
        border-radius: 6px;
    }
    QScrollBar::handle:vertical {
        background-color: #d1d5db;
        border-radius: 6px;
        min-height: 20px;
    }
    QScrollBar::handle:vertical:hover {
        background-color: #9ca3af;
    }
    QScrollBar::add-line:vertical,
    QScrollBar::sub-line:vertical {
        height: 0px;
    }
    QScrollBar:horizontal {
        background-color: #f3f4f6;
        height: 12px;
        border-radius: 6px;
    }
    QScrollBar::handle:horizontal {
        background-color: #d1d5db;
        border-radius: 6px;
        min-width: 20px;
    }
    QScrollBar::handle:horizontal:hover {
        background-color: #9ca3af;
    }
    QScrollBar::add-line:horizontal,
    QScrollBar::sub-line:horizontal {
        width: 0px;
    }

    /* 状态栏样式 */
    QStatusBar {
        background-color: #f3f4f6;
        color: #6b7280;
        border-top: 1px solid #e5e7eb;
    }
"""


def get_protocol_color(protocol_name: str):
    """获取协议对应的Tailwind颜色"""
    from PyQt6.QtGui import QColor

    protocol_colors = {
        "TCP": QColor("#2563eb"),      # blue-600
        "UDP": QColor("#059669"),      # emerald-600
        "ICMP": QColor("#dc2626"),     # red-600
        "ARP": QColor("#d97706"),      # amber-600
        "SCTP": QColor("#7c3aed"),     # violet-600
        "IP": QColor("#4b5563"),       # gray-600
        "IPv6": QColor("#0891b2"),     # cyan-600
    }
    return protocol_colors.get(protocol_name)
