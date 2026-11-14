#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LinSpectacles Resolver Inspector standalone launcher."""
import sys
from pathlib import Path

APPLETS_ROOT = Path(__file__).resolve().parent.parent
if str(APPLETS_ROOT) not in sys.path:
    sys.path.insert(0, str(APPLETS_ROOT))

from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import QApplication, QMainWindow
from linspectacles_resolver_inspector.resolver_inspector.applet import (
    ResolverInspectorTab, APPLET_NAME, APPLET_VERSION, APPLET_PUBLISHER,
)
from linspectacles_resolver_inspector.resolver_inspector._support import STANDALONE_STYLESHEET


def main():
    app = QApplication(sys.argv)
    app.setApplicationName(APPLET_NAME)
    app.setApplicationVersion(APPLET_VERSION)
    app.setOrganizationName(APPLET_PUBLISHER)
    app.setStyleSheet(STANDALONE_STYLESHEET)
    icon_path = Path(__file__).resolve().parent / "resolver_inspector" / "icon.png"
    if icon_path.is_file():
        app.setWindowIcon(QIcon(str(icon_path)))
    win = QMainWindow()
    win.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet")
    if icon_path.is_file():
        win.setWindowIcon(QIcon(str(icon_path)))
    win.resize(1320, 820)
    win.setCentralWidget(ResolverInspectorTab())
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
