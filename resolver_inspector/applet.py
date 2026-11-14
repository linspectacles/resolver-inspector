#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

APPLET_ID = "linspectacles-resolver-inspector"
APPLET_NAME = "Resolver Inspector"
APPLET_VERSION = "0.0.14"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"
APPLET_PUBLISHER = "brunonlinespace"
APPLET_ORGANIZATION_ID = "linspectacles"
APPLET_ORGANIZATION_URL = "https://github.com/linspectacles/"
APPLET_REPOSITORY = "https://github.com/linspectacles/resolver-inspector"

from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QProcess, QSettings, Qt, QTimer, QUrl
from PyQt6.QtGui import QBrush, QColor, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFrame,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QMessageBox, QPushButton,
    QSplitter, QTableWidget, QTableWidgetItem, QTabWidget, QTextEdit, QVBoxLayout,
    QWidget,
)

from ._support import (
    MetadataHighlighter, NumericTableWidgetItem, apply_metadata_font,
    export_records_dialog, metadata_font_from_string, metadata_font_qss,
)
from .resolver_backend import (
    cache_command_preflight, collect_resolved_snapshot, domain_records, format_server,
    global_records, link_records, parse_cache_json_output, parse_cache_text_output, statistics_records,
)


VIEW_COLUMNS = {
    "Global": [
        ("scope", "Scope", 100, "left"),
        ("backend", "Backend", 180, "left"),
        ("dns_servers", "DNS Servers", 260, "left"),
        ("current_dns", "Current DNS Server", 250, "left"),
        ("search_domains", "Search Domains", 240, "left"),
        ("protocols", "Protocols", 240, "left"),
        ("dnssec", "DNSSEC", 190, "left"),
    ],
    "Links": [
        ("ifindex", "Link", 75, "right"),
        ("interface", "Interface", 145, "left"),
        ("dns_servers", "DNS Servers", 250, "left"),
        ("current_dns", "Current DNS Server", 220, "left"),
        ("domains", "Domains", 240, "left"),
        ("default_route", "Default Route", 110, "left"),
        ("protocols", "Protocols", 220, "left"),
        ("dnssec", "DNSSEC", 175, "left"),
    ],
    "Domains": [
        ("domain", "Domain", 280, "left"),
        ("kind", "Kind", 115, "left"),
        ("scope", "Scope", 90, "left"),
        ("interface", "Link", 145, "left"),
        ("default_route", "Default Route", 110, "left"),
        ("dns_server", "Current DNS Server", 260, "left"),
    ],
    "Cache": [
        ("name", "Name", 320, "left"),
        ("type", "Type", 90, "left"),
        ("data", "Data", 430, "left"),
        ("scope", "Scope", 150, "left"),
        ("protocol", "Protocol", 100, "left"),
    ],
    "Statistics": [
        ("group", "Group", 120, "left"),
        ("metric", "Metric", 250, "left"),
        ("value", "Value", 160, "right"),
        ("meaning", "Meaning", 520, "left"),
    ],
}

NUMERIC_BY_VIEW = {"Links": {"ifindex"}, "Statistics": {"value"}}


SPECIALIST_CONTEXT = {
    "D-Bus Inspector": "Resolver Inspector owns resolve1 resolver semantics; D-Bus Inspector can expose the underlying org.freedesktop.resolve1 API shape.",
    "Resource Monitor": "Resource Monitor owns live network activity; Resolver Inspector owns name-resolution configuration and resolver state.",
}


def _source_canvas(owner):
    w = QTextEdit(); w.setReadOnly(True); w.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    font = getattr(owner, "_metadata_font", None)
    if font is not None:
        w.setFont(font); w.document().setDefaultFont(font); w.setCurrentFont(font)
    font_rule = metadata_font_qss(font) if font is not None else ""
    w.setStyleSheet("QTextEdit { " + font_rule + " background-color:#151719; color:#dcdcdc; border:1px solid #333333; }")
    return w


def _append_source_group(widget, heading_text, lines):
    heading = QTextCharFormat(); heading.setForeground(QColor("#9cdcfe")); heading.setFontWeight(600)
    value = QTextCharFormat(); value.setForeground(QColor("#dcdcdc"))
    cursor = widget.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.End)
    if cursor.position() > 0: cursor.insertText("\n", value)
    cursor.insertText(str(heading_text) + "\n", heading)
    for line in lines: cursor.insertText("  " + str(line) + "\n", value)
    widget.setTextCursor(cursor)


def _populate_sources(widget, owner):
    widget.clear()
    snap = owner.snapshot or {}
    active = bool(snap.get("resolved_active"))
    _append_source_group(widget, "ACTIVE RESOLVER BACKEND", [
        "systemd-resolved / org.freedesktop.resolve1" if active else "Traditional resolver configuration",
        f"systemd-resolved already running: {'Yes' if active else 'No'}",
        f"Unique D-Bus owner: {snap.get('owner') or 'None'}",
        "The applet checks bus ownership first and does not intentionally start systemd-resolved.",
    ])
    _append_source_group(widget, "GLOBAL / PER-LINK STATE", [
        "org.freedesktop.resolve1.Manager properties (already-running unique owner only)",
        "org.freedesktop.resolve1.Link properties under /org/freedesktop/resolve1/link/_<ifindex>",
        "DNS/DNSEx, CurrentDNSServer, Domains, DefaultRoute, LLMNR, MulticastDNS, DNSOverTLS and DNSSEC are read-only properties.",
    ])
    _append_source_group(widget, "CACHE", [
        "Resolver cache statistics come directly from org.freedesktop.resolve1.Manager.CacheStatistics.",
        "Detailed cache contents are read only after an explicit Cache scan, using resolvectl show-cache.",
        "Ordinary scans use --no-ask-password; the optional Privileged mode permits systemd-resolved PolicyKit authentication only after confirmation.",
        "There is no installed privileged helper or elevated GUI; privilege mode is local to Cache and ends when leaving the view.",
        "No cache flush, reset-server-features, resolver query or monitor command is used.",
    ])
    _append_source_group(widget, "STATISTICS", [
        "org.freedesktop.resolve1.Manager.TransactionStatistics",
        "org.freedesktop.resolve1.Manager.CacheStatistics",
        "org.freedesktop.resolve1.Manager.DNSSECStatistics / DNSSECSupported",
        "Counters are snapshots; no rates are calculated and ResetStatistics is never invoked.",
    ])
    _append_source_group(widget, "RESOLVER CONFIGURATION", [
        "/etc/resolv.conf — nameserver/search/domain/options context and fallback backend",
        f"Current interpretation: {(snap.get('resolv_conf') or {}).get('kind') or 'Not acquired'}",
    ])
    _append_source_group(widget, "NAME SERVICE CONTEXT", [
        "/etc/nsswitch.conf hosts: line",
        f"Current hosts order: {(snap.get('nsswitch') or {}).get('hosts') or 'Not exposed'}",
        "NSS is contextual: Resolver Inspector does not attempt to inspect every NSS database/module in this release.",
    ])
    _append_source_group(widget, "BOUNDARIES", [
        "No DNS server/domain/default-route/LLMNR/mDNS/DNS-over-TLS/DNSSEC changes.",
        "No resolv.conf or nsswitch.conf editing.",
        "No cache flush, statistics reset, server-feature reset or resolver queries.",
        "No resolvectl monitor, signal subscription, passive DNS logging or background query capture.",
    ])
    cur = widget.textCursor(); cur.movePosition(QTextCursor.MoveOperation.Start); widget.setTextCursor(cur); widget.verticalScrollBar().setValue(0)


class ResolverOptionsDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner); self.owner = owner
        self.setWindowTitle("Options — Resolver Inspector"); self.resize(940, 700)
        root = QVBoxLayout(self); tabs = QTabWidget(); root.addWidget(tabs, 1)

        appearance = QWidget(); al = QVBoxLayout(appearance); al.setContentsMargins(12,12,12,12); al.setSpacing(10)
        h = QLabel("Appearance"); f=h.font(); f.setBold(True); h.setFont(f); al.addWidget(h)
        self.meta = QCheckBox("Show Metadata Details panel (F3)"); self.meta.setChecked(owner.metadata_visible)
        self.meta.toggled.connect(lambda c: owner.set_metadata_visible(bool(c), persist=True)); al.addWidget(self.meta)
        row = QHBoxLayout(); row.addWidget(QLabel("Metadata layout:")); self.orientation = QComboBox(); self.orientation.addItems(["Horizontal", "Vertical"]); self.orientation.setCurrentText(owner.details_orientation.title()); self.orientation.currentTextChanged.connect(lambda t: owner.set_details_orientation(str(t).lower(), persist=True)); row.addWidget(self.orientation); row.addStretch(1); al.addLayout(row)
        note = QLabel("Shortcuts: F3 Metadata Details; Ctrl+L Horizontal/Vertical; Shift+F5 Refresh active snapshot; Ctrl+/ Options."); note.setWordWrap(True); al.addWidget(note); al.addStretch(1); tabs.addTab(appearance, "Appearance")

        sources = QWidget(); sl=QVBoxLayout(sources); sl.setContentsMargins(12,12,12,12); sl.setSpacing(10)
        sh=QLabel("Data Sources"); sf=sh.font(); sf.setBold(True); sh.setFont(sf); sl.addWidget(sh)
        sn=QLabel("Direct resolver state where systemd-resolved is already running, plus conventional resolver/NSS fallback. All operations are inspection-only."); sn.setWordWrap(True); sl.addWidget(sn)
        self.sources_text = _source_canvas(owner); _populate_sources(self.sources_text, owner); sl.addWidget(self.sources_text,1); tabs.addTab(sources,"Sources")

        export = QWidget(); el=QVBoxLayout(export); el.setContentsMargins(12,12,12,12); el.setSpacing(10)
        eh=QLabel("Export"); ef=eh.font(); ef.setBold(True); eh.setFont(ef); el.addWidget(eh)
        en=QLabel("Export contains only the current already-acquired view. It never refreshes resolver state, reads cache contents, or performs DNS queries."); en.setWordWrap(True); el.addWidget(en); el.addStretch(1)
        er=QHBoxLayout(); er.addStretch(1); eb=QPushButton("Export Current View..."); eb.clicked.connect(owner.export_current_view); er.addWidget(eb); el.addLayout(er); tabs.addTab(export,"Export")

        # About — match the official LinSpectacles applet family presentation.
        about = QWidget()
        about_layout = QVBoxLayout(about)
        about_layout.setContentsMargins(24, 20, 24, 18)
        about_layout.setSpacing(8)

        icon_label = QLabel()
        icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_label.setFixedSize(112, 112)
        icon_path = Path(__file__).resolve().parent / "icon.png"
        if icon_path.is_file():
            pix = QPixmap(str(icon_path))
            if not pix.isNull():
                icon_label.setPixmap(pix.scaled(
                    112, 112,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                ))
        about_layout.addWidget(icon_label, alignment=Qt.AlignmentFlag.AlignHCenter)

        name = QLabel("<h2 style='margin:0'>Resolver Inspector</h2>")
        name.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(name)

        version = QLabel(f"Version {APPLET_VERSION}")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(version)

        slogan = QLabel("<b>Expose. Explore. Explain.</b>")
        slogan.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(slogan)

        desc = QLabel(
            "A read-only LinSpectacles applet for inspecting Linux name-resolution "
            "configuration and state: global and per-link DNS, routing/search "
            "domains, protocols, DNSSEC, cache, and resolver statistics."
        )
        desc.setWordWrap(True)
        desc.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(desc)

        details = QLabel(
            "<b>Build:</b> Standalone LinSpectacles applet<br>"
            "<b>Organisation ID:</b> "
            f"<a href='{APPLET_ORGANIZATION_URL}'>{APPLET_ORGANIZATION_ID}</a><br>"
            f"<b>Applet ID:</b> {APPLET_ID}"
        )
        details.setWordWrap(True)
        details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
            | Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details.setOpenExternalLinks(True)
        details.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(details)

        copyright_label = QLabel(
            "Copyright © 2026 "
            "<a href='https://github.com/brunonlinespace'>brunonlinespace</a>"
        )
        copyright_label.setOpenExternalLinks(True)
        copyright_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(copyright_label)

        license_label = QLabel("Licensed under GNU GPLv3 or later.")
        license_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(license_label)

        source_root = Path(__file__).resolve().parent.parent
        readme_url = QUrl.fromLocalFile(
            str(source_root / "README.md")
        ).toString()
        license_url = QUrl.fromLocalFile(
            str(source_root / "LICENSE")
        ).toString()
        links = QLabel(
            f"<a href='{readme_url}'>README</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{license_url}'>License</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{APPLET_REPOSITORY}'>Repository</a>"
        )
        links.setOpenExternalLinks(True)
        links.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(links)
        about_layout.addStretch(1)
        tabs.addTab(about, "About")

        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)


class ResolverInspectorTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.settings = QSettings("brunonlinespace", "Resolver Inspector")
        self.current_view = str(self.settings.value("view", "Links"))
        if self.current_view not in VIEW_COLUMNS: self.current_view = "Links"
        self.details_orientation = str(self.settings.value("details_orientation", "horizontal"))
        if self.details_orientation not in {"horizontal","vertical"}: self.details_orientation="horizontal"
        raw_visible = self.settings.value("metadata_visible", True)
        self.metadata_visible = str(raw_visible).lower() not in {"false","0","no"}
        self._metadata_font = metadata_font_from_string(str(self.settings.value("metadata_font", "")))
        self.snapshot: dict[str, Any] = {}
        self.cache_records: list[dict[str, Any]] = []
        self.cache_error = ""
        self._cache_scan_complete = False
        self._cache_access_state = "off"
        self._cache_access_method = ""
        self._cache_process = None
        self._cache_process_interactive = False
        self._cache_process_text = False
        self._cache_process_timeout = QTimer(self)
        self._cache_process_timeout.setSingleShot(True)
        self._cache_process_timeout.timeout.connect(self._cache_timeout)
        self._applet_active = True
        self._shutting_down = False
        self.records_by_view = {name: [] for name in VIEW_COLUMNS}
        self.visible_records: list[dict[str, Any]] = []
        self._build_ui(); self._collect_snapshot(initial=True); self.load_current_view()

    def _build_ui(self):
        root=QVBoxLayout(self); root.setContentsMargins(12,12,12,12); root.setSpacing(10)
        top=QHBoxLayout()
        self.total_label = QLabel("Total Links: 0")
        total_font = self.total_label.font()
        total_font.setBold(True)
        total_font.setPointSize(max(total_font.pointSize(), 11))
        self.total_label.setFont(total_font)
        top.addWidget(self.total_label)
        top.addStretch(1)
        self.view_label = QLabel("View:")
        self.view_label.setStyleSheet("font-weight:600;")
        top.addWidget(self.view_label)
        self.view_combo=QComboBox(); self.view_combo.addItems(list(VIEW_COLUMNS)); self.view_combo.setMinimumWidth(170); self.view_combo.setCurrentText(self.current_view); self.view_combo.currentTextChanged.connect(self._view_changed); top.addWidget(self.view_combo)
        self.priv_button = QPushButton("Privileged: Off")
        self.priv_button.setToolTip(
            "Optional authorization for explicit Cache scans using systemd-resolved's PolicyKit interface. "
            "No installed helper, root GUI, or persistent privileged process is used."
        )
        self.priv_button.clicked.connect(self.toggle_cache_privileged)
        top.addWidget(self.priv_button)
        self.refresh_btn=QPushButton("Refresh"); self.refresh_btn.clicked.connect(self.refresh_active); top.addWidget(self.refresh_btn)
        self.options_btn=QPushButton("Options..."); self.options_btn.clicked.connect(self.open_options); top.addWidget(self.options_btn); root.addLayout(top)

        filters=QHBoxLayout(); lab=QLabel("Search:"); lab.setStyleSheet("font-weight:600;"); filters.addWidget(lab); self.search=QLineEdit(); self.search.setPlaceholderText("Search current snapshot..."); self.search.setMaximumWidth(320); self.search.textChanged.connect(self.apply_filter); filters.addWidget(self.search)
        fl=QLabel("Filter:"); fl.setStyleSheet("font-weight:600;"); filters.addWidget(fl); self.filter_combo=QComboBox(); self.filter_combo.setMinimumWidth(190); self.filter_combo.currentTextChanged.connect(self.apply_filter); filters.addWidget(self.filter_combo)
        self.filter_status=QLabel(""); ff=self.filter_status.font(); ff.setItalic(True); self.filter_status.setFont(ff); filters.addWidget(self.filter_status); filters.addStretch(1); root.addLayout(filters)

        self.splitter=QSplitter(Qt.Orientation.Horizontal if self.details_orientation=="horizontal" else Qt.Orientation.Vertical); root.addWidget(self.splitter,1)
        self.table=QTableWidget(); self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection); self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.table.setAlternatingRowColors(True); self.table.verticalHeader().setVisible(False); self.table.itemSelectionChanged.connect(self._selection_changed); self.table.horizontalHeader().setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu); self.table.horizontalHeader().customContextMenuRequested.connect(self._column_menu); self.table.horizontalHeader().sectionResized.connect(self._save_column_widths); self.table.horizontalHeader().sortIndicatorChanged.connect(self._save_sort); self.splitter.addWidget(self.table)
        right=QWidget(); rl=QVBoxLayout(right)
        if self.details_orientation == "vertical":
            rl.setContentsMargins(0,8,0,0)
        else:
            rl.setContentsMargins(8,0,0,0)
        mh=QLabel("Metadata Details"); mf=mh.font(); mf.setBold(True); mf.setPointSize(max(11,mf.pointSize())); mh.setFont(mf); rl.addWidget(mh)
        self.info=QTextEdit(); self.info.setReadOnly(True); self.info.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth); self.info.setFont(self._metadata_font); self.info.document().setDefaultFont(self._metadata_font); self.info.setCurrentFont(self._metadata_font); self.info.setStyleSheet("QTextEdit { background:#1e1e1e; color:#dcdcdc; border:1px solid #666; "+metadata_font_qss(self._metadata_font)+" }"); self.highlighter=MetadataHighlighter(self.info.document()); rl.addWidget(self.info,1); self.splitter.addWidget(right); self.metadata_panel=right
        self.splitter.splitterMoved.connect(self._save_splitter)
        self.status=QLabel("Ready"); sf=self.status.font(); sf.setItalic(True); self.status.setFont(sf); self.status.setFrameShape(QFrame.Shape.NoFrame); self.status.setContentsMargins(4,4,4,4); root.addWidget(self.status)
        QShortcut(QKeySequence("F3"),self,activated=self.toggle_metadata); QShortcut(QKeySequence("Ctrl+L"),self,activated=self.toggle_orientation); QShortcut(QKeySequence("Shift+F5"),self,activated=self.refresh_active); QShortcut(QKeySequence("Ctrl+/"),self,activated=self.open_options)
        self.set_metadata_visible(self.metadata_visible,persist=False); self._configure_filter(); self._configure_columns(); self._restore_view_state()
        self._update_cache_access_ui()

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        settings = settings or {}
        self._metadata_font = apply_metadata_font(self.info, settings.get("metadata_font", ""))
        self.info.setStyleSheet("QTextEdit { background:#1e1e1e; color:#dcdcdc; border:1px solid #666; "+metadata_font_qss(self._metadata_font)+" }")
        if self._current_record() is not None:
            self._selection_changed()

    # Initramfs Inspector 0.0.5 is the visual authority. Cache uses one-shot
    # resolvectl reads, NOT Initramfs's installed privileged helper/session.
    PRIVILEGE_ACTIVE_QSS = (
        "QPushButton { background: #6a4b0c; color: #fff4d2; "
        "border: 1px solid #d6a23d; border-radius: 4px; "
        "padding: 5px 10px; font-weight: 600; } "
        "QPushButton:hover { border-color: #f2c96d; }"
    )

    def _apply_cache_access_theme(self):
        active = self._cache_access_state == "on"
        key_fg = "#f2d18b" if active else "#4ec9b0"
        value_fg = "#e5bd70" if active else "#ce9178"
        status_bg = "#3a2d13" if active else "#252526"
        status_fg = "#f2d18b" if active else "#dcdcdc"
        self.highlighter.set_colors(key_fg, value_fg, "#dcdcdc")
        self.status.setStyleSheet(
            f"QLabel {{ background: {status_bg}; color: {status_fg}; padding: 4px; }}"
        )
        # Only the explicitly authorized Cache dataset gets amber table rows.
        self._style_cache_rows()

    def _style_cache_rows(self):
        if self.current_view != "Cache" or self._cache_access_state != "on":
            return
        for row in range(self.table.rowCount()):
            for col in range(self.table.columnCount()):
                item = self.table.item(row, col)
                if item is not None:
                    item.setForeground(QBrush(QColor("#e5bd70")))
                    item.setToolTip(
                        "Cache returned by an explicitly authorized systemd-resolved read; "
                        "an authentication prompt may not have been necessary."
                    )

    def _update_cache_access_ui(self):
        self.priv_button.setVisible(self.current_view == "Cache")
        if self._cache_access_state == "on":
            self.priv_button.setText("Privileged: On")
            self.priv_button.setEnabled(True)
            self.priv_button.setStyleSheet(self.PRIVILEGE_ACTIVE_QSS)
        elif self._cache_access_state == "authorizing":
            self.priv_button.setText("Privileged: Authorizing…")
            self.priv_button.setEnabled(False)
            self.priv_button.setStyleSheet("")
        else:
            self.priv_button.setText("Privileged: Off")
            self.priv_button.setEnabled(True)
            self.priv_button.setStyleSheet("")
        self.refresh_btn.setText(
            ("Scan Again" if self._cache_scan_complete else "Scan")
            if self.current_view == "Cache" else "Refresh"
        )
        self.refresh_btn.setEnabled(self._cache_process is None)
        self._apply_cache_access_theme()

    def _cancel_cache_process(self):
        self._cache_process_timeout.stop()
        process = self._cache_process
        self._cache_process = None
        if process is not None:
            process.blockSignals(True)
            if process.state() != QProcess.ProcessState.NotRunning:
                process.kill()
                process.waitForFinished(200)
            process.deleteLater()

    def _clear_cache_dataset(self):
        self._cache_scan_complete = False
        self.cache_records = []
        self.cache_error = ""
        self._cache_access_method = ""
        self.records_by_view["Cache"] = []
        if self.current_view == "Cache":
            self._configure_filter()
            self.apply_filter()

    def _end_cache_privilege(self, message):
        had_activity = self._cache_process is not None or self._cache_access_state != "off"
        self._cancel_cache_process()
        self._cache_access_state = "off"
        self._clear_cache_dataset()
        self._update_cache_access_ui()
        if had_activity and message:
            self.set_status(message)

    def toggle_cache_privileged(self):
        if self._cache_access_state == "authorizing":
            return
        if self._cache_access_state == "on":
            self._end_cache_privilege(
                "Privileged: Off — authorized Cache results cleared. "
                "Press Scan for an ordinary non-interactive Cache scan."
            )
            return
        answer = QMessageBox.question(
            self,
            "Resolver Cache — Privileged Access",
            "Detailed DNS cache contents may require systemd-resolved PolicyKit authorization.\n\n"
            "Allow one explicit read-only Cache scan with interactive authentication enabled?\n\n"
            "Your desktop may request authentication. Resolver Inspector and its GUI "
            "will not run as root; no persistent privileged helper or session is started.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            self.set_status("Privileged: Off — interactive authorization was not requested.")
            return
        self._start_cache_scan(interactive=True)

    def _start_cache_scan(self, *, interactive=False):
        if self.current_view != "Cache" or self._cache_process is not None:
            return
        exe, why = cache_command_preflight(bool(self.snapshot.get("resolved_active")))
        if not exe:
            self._cache_access_state = "off"
            self._clear_cache_dataset()
            self._update_cache_access_ui()
            self.set_status("Privileged: Off — " + why)
            return
        self._clear_cache_dataset()
        self._cache_access_state = "authorizing" if interactive else "off"
        self._update_cache_access_ui()
        self._launch_cache_process(exe, interactive=interactive, text_mode=False)

    def _launch_cache_process(self, exe, *, interactive, text_mode):
        process = QProcess(self)
        self._cache_process = process
        self._cache_process_interactive = bool(interactive)
        self._cache_process_text = bool(text_mode)
        args = (["--no-pager", "show-cache"] if text_mode else ["--json=short", "show-cache"])
        if not interactive:
            args.insert(0, "--no-ask-password")
        process.setProgram(exe)
        process.setArguments(args)
        process.finished.connect(
            lambda code, status, p=process: self._cache_finished(p, code, status)
        )
        process.errorOccurred.connect(
            lambda error, p=process: self._cache_start_error(p, error)
        )
        self._cache_process_timeout.start(120000 if interactive else 12000)
        if interactive:
            self.set_status("Privileged: Authorizing… — waiting for systemd-resolved Cache access.")
        else:
            self.set_status("Scanning Cache without interactive authentication…")
        self._update_cache_access_ui()
        process.start()

    def _cache_timeout(self):
        if self._cache_process is None:
            return
        self._cache_scan_failed("Cache authorization timed out." if self._cache_process_interactive
                                else "Ordinary Cache scan timed out.")

    def _cache_start_error(self, process, error):
        if process is not self._cache_process:
            return
        if error == QProcess.ProcessError.FailedToStart:
            self._cache_scan_failed(f"Cache scan could not start: {process.errorString()}")

    def _cache_scan_failed(self, message):
        self._cancel_cache_process()
        self._cache_access_state = "off"
        self._clear_cache_dataset()
        self._update_cache_access_ui()
        self.set_status("Privileged: Off — " + str(message))

    @staticmethod
    def _json_option_unsupported(message):
        text = message.lower()
        return any(word in text for word in (
            "unrecognized option", "unrecognised option", "unknown option",
            "invalid option", "unsupported option", "unknown argument",
        )) and ("json" in text or "--json" in text)

    def _cache_finished(self, process, code, exit_status):
        if process is not self._cache_process:
            return
        self._cache_process_timeout.stop()
        stdout = bytes(process.readAllStandardOutput()).decode("utf-8", "replace")
        stderr = bytes(process.readAllStandardError()).decode("utf-8", "replace").strip()
        interactive = self._cache_process_interactive
        text_mode = self._cache_process_text
        exe = process.program()
        self._cache_process = None
        process.deleteLater()
        if exit_status != QProcess.ExitStatus.NormalExit:
            self._cache_scan_failed("Cache inspection process exited unexpectedly.")
            return
        if code != 0:
            if not text_mode and self._json_option_unsupported(stderr):
                self._launch_cache_process(exe, interactive=interactive, text_mode=True)
                return
            if not interactive and any(token in stderr.lower() for token in (
                "permission denied", "access denied", "authorization required",
                "authentication required", "interactive authentication", "not authorized",
                "not authorised", "permission", "polkit",
            )):
                self._cache_scan_failed(
                    "Cache authorization required — choose Privileged: Off to request "
                    "an explicitly confirmed authorized scan. " + stderr
                )
            else:
                self._cache_scan_failed(
                    "Cache scan cancelled, denied or failed: " + (stderr or f"resolvectl exit status {code}")
                )
            return
        try:
            records = parse_cache_text_output(stdout) if text_mode else parse_cache_json_output(stdout)
        except (ValueError, TypeError) as exc:
            # Only fall back on a successful command whose JSON output cannot be parsed.
            if not text_mode:
                self._launch_cache_process(exe, interactive=interactive, text_mode=True)
                return
            self._cache_scan_failed(f"Cache output could not be parsed: {exc}")
            return
        self.cache_records = records
        self._cache_scan_complete = True
        self.cache_error = ""
        self._cache_access_method = (
            "Interactive authentication permitted (PolicyKit prompt not confirmed)"
            if interactive else "Ordinary non-interactive (--no-ask-password)"
        )
        self.records_by_view["Cache"] = records
        self._cache_access_state = "on" if interactive else "off"
        self._configure_filter()
        self.apply_filter()
        self._update_cache_access_ui()
        if interactive:
            self.set_status(
                f"Privileged: On — {len(records)} Cache record(s) acquired with "
                "interactive authorization permitted; no persistent elevated process."
            )
        else:
            self.set_status(f"Ordinary Cache scan complete: {len(records)} record(s); no authentication requested.")

    def set_applet_active(self, active):
        self._applet_active = bool(active)
        if not self._applet_active and (self._cache_process is not None or self._cache_access_state != "off"):
            self._end_cache_privilege("Privileged: Off — Cache access ended because Resolver Inspector is no longer active.")

    def hideEvent(self, event):
        if not self._shutting_down and (self._cache_process is not None or self._cache_access_state != "off"):
            self._end_cache_privilege("Privileged: Off — Cache access ended because Resolver Inspector is no longer visible.")
        super().hideEvent(event)

    def shutdown(self):
        self._shutting_down = True
        self._end_cache_privilege("")

    def _settings_key(self,suffix): return f"view/{self.current_view}/{suffix}"
    def set_status(self,text): self.status.setText(str(text))
    def _append(self,text): cur=self.info.textCursor(); cur.movePosition(QTextCursor.MoveOperation.End); cur.insertText(str(text)); self.info.setTextCursor(cur)
    def _section(self,name): self._append(f"\n--- {name} ---\n" if self.info.toPlainText() else f"--- {name} ---\n")
    def _kv(self,key,value): self._append(f"{key}: {value}\n")
    def _reset_info_top(self): cur=self.info.textCursor(); cur.movePosition(QTextCursor.MoveOperation.Start); self.info.setTextCursor(cur); self.info.verticalScrollBar().setValue(0)

    def _collect_snapshot(self, initial=False):
        try:
            self.snapshot = collect_resolved_snapshot()
            active = bool(self.snapshot.get("resolved_active"))
            if active:
                self.set_status(f"Resolver snapshot acquired from already-running systemd-resolved ({self.snapshot.get('owner')}).")
            else:
                self.set_status("systemd-resolved is not active/available; using resolv.conf and NSS resolver context.")
        except Exception as exc:
            self.snapshot = {}; self.set_status(f"Resolver acquisition failed: {exc}")
            if not initial: QMessageBox.warning(self,"Resolver Inspector",f"Resolver acquisition failed:\n{exc}")
        self.records_by_view["Global"] = global_records(self.snapshot)
        self.records_by_view["Links"] = link_records(self.snapshot)
        self.records_by_view["Domains"] = domain_records(self.snapshot)
        self.records_by_view["Statistics"] = statistics_records(self.snapshot)
        self.cache_records=[]; self.cache_error=""; self._cache_scan_complete=False; self.records_by_view["Cache"]=[]

    def _view_changed(self,text):
        if text not in VIEW_COLUMNS: return
        if (self.current_view == "Cache" and text != "Cache" and
                (self._cache_process is not None or self._cache_access_state != "off")):
            self._end_cache_privilege("Privileged: Off — Cache authorization ended because the Cache view was left.")
        self.current_view=text; self.settings.setValue("view",text); self.search.clear(); self._configure_filter(); self._configure_columns(); self.load_current_view()
        self._update_cache_access_ui()

    def _configure_filter(self):
        values=["All"]
        if self.current_view=="Links": values += ["Has DNS","Default Route","DNSSEC Enabled"]
        elif self.current_view=="Domains": values += ["Search","Route-only"]
        elif self.current_view=="Cache":
            types=sorted({str(r.get("type")) for r in self.records_by_view.get("Cache",[]) if r.get("type")})
            values += [f"Type: {t}" for t in types]
        elif self.current_view=="Statistics": values += ["Transactions","Cache","DNSSEC"]
        self.filter_combo.blockSignals(True); self.filter_combo.clear(); self.filter_combo.addItems(values); saved=str(self.settings.value(self._settings_key("filter"),"All")); idx=self.filter_combo.findText(saved); self.filter_combo.setCurrentIndex(idx if idx>=0 else 0); self.filter_combo.blockSignals(False)

    def _configure_columns(self):
        cols=VIEW_COLUMNS[self.current_view]; self.table.setSortingEnabled(False); self.table.clear(); self.table.setColumnCount(len(cols)); self.table.setHorizontalHeaderLabels([c[1] for c in cols]); self.table.setRowCount(0)
        hidden={x for x in str(self.settings.value(self._settings_key("hidden_columns"),"")).split(",") if x}; widths=str(self.settings.value(self._settings_key("widths"),"")); parsed=[]
        try: parsed=[int(x) for x in widths.split(",") if x]
        except ValueError: parsed=[]
        for i,(cid,_lab,w,_align) in enumerate(cols): self.table.setColumnWidth(i,parsed[i] if i<len(parsed) and parsed[i]>20 else w); self.table.setColumnHidden(i,cid in hidden)
        self._update_resize_modes(); section=int(self.settings.value(self._settings_key("sort_section"),0) or 0); order=int(self.settings.value(self._settings_key("sort_order"),0) or 0)
        if 0<=section<len(cols): self.table.horizontalHeader().setSortIndicator(section,Qt.SortOrder.DescendingOrder if order else Qt.SortOrder.AscendingOrder)

    def _update_resize_modes(self):
        header=self.table.horizontalHeader(); visible=[i for i in range(self.table.columnCount()) if not self.table.isColumnHidden(i)]
        if not visible:return
        last=visible[-1]
        for i in visible: header.setSectionResizeMode(i,QHeaderView.ResizeMode.Stretch if i==last else QHeaderView.ResizeMode.Interactive)

    def _column_menu(self,pos):
        menu=QMenu(self); cols=VIEW_COLUMNS[self.current_view]
        for i,(_cid,label,*_) in enumerate(cols):
            act=menu.addAction(label); act.setCheckable(True); act.setChecked(not self.table.isColumnHidden(i)); act.triggered.connect(lambda checked,idx=i:self._set_column_visible(idx,checked))
        menu.exec(self.table.horizontalHeader().mapToGlobal(pos))

    def _set_column_visible(self,index,visible):
        if not visible and sum(not self.table.isColumnHidden(i) for i in range(self.table.columnCount()))<=1: self.set_status("At least one column must remain visible."); return
        self.table.setColumnHidden(index,not visible); self._update_resize_modes(); self._save_hidden_columns()
    def _save_hidden_columns(self): ids=[VIEW_COLUMNS[self.current_view][i][0] for i in range(self.table.columnCount()) if self.table.isColumnHidden(i)]; self.settings.setValue(self._settings_key("hidden_columns"),",".join(ids))
    def _save_column_widths(self,*_): self.settings.setValue(self._settings_key("widths"),",".join(str(self.table.columnWidth(i)) for i in range(self.table.columnCount())))
    def _save_sort(self,section,order): self.settings.setValue(self._settings_key("sort_section"),int(section)); self.settings.setValue(self._settings_key("sort_order"),1 if order==Qt.SortOrder.DescendingOrder else 0)
    def _save_splitter(self,*_): self.settings.setValue(f"splitter/{self.details_orientation}",",".join(str(x) for x in self.splitter.sizes()))
    def _restore_view_state(self):
        raw=str(self.settings.value(f"splitter/{self.details_orientation}",""))
        try:sizes=[int(x) for x in raw.split(",") if x]
        except ValueError:sizes=[]
        if len(sizes)==2:
            self.splitter.setSizes(sizes)
        else:
            # Use the family's initial pane proportions only when no preference exists.
            defaults = [480, 700] if self.details_orientation == "horizontal" else [430, 330]
            self.splitter.setSizes(defaults)
    def set_metadata_visible(self,visible,persist=True): self.metadata_visible=bool(visible); self.metadata_panel.setVisible(self.metadata_visible); self.settings.setValue("metadata_visible",self.metadata_visible) if persist else None
    def toggle_metadata(self): self.set_metadata_visible(not self.metadata_visible)
    def set_details_orientation(self,orientation,persist=True):
        if orientation not in {"horizontal","vertical"}:return
        self._save_splitter(); self.details_orientation=orientation; self.splitter.setOrientation(Qt.Orientation.Horizontal if orientation=="horizontal" else Qt.Orientation.Vertical)
        if orientation == "vertical":
            self.metadata_panel.layout().setContentsMargins(0,8,0,0)
        else:
            self.metadata_panel.layout().setContentsMargins(8,0,0,0)
        self._restore_view_state(); self.settings.setValue("details_orientation",orientation) if persist else None
    def toggle_orientation(self): self.set_details_orientation("vertical" if self.details_orientation=="horizontal" else "horizontal")

    def load_current_view(self):
        # Selecting or restoring Cache never runs resolvectl or requests authorization.
        self.apply_filter()
        if self.current_view == "Cache" and not self._cache_scan_complete:
            self.set_status("Cache not scanned — press Scan for ordinary inspection; Privileged: Off enables an explicitly confirmed authorized scan.")
        elif self.current_view == "Cache" and self.cache_error:
            self.set_status(self.cache_error)
        elif self.current_view in {"Links","Statistics"} and not self.records_by_view.get(self.current_view) and not self.snapshot.get("resolved_active"):
            self.set_status(f"{self.current_view} are unavailable with the traditional resolv.conf/NSS fallback backend.")

    def _match_filter(self,r):
        f=self.filter_combo.currentText() or "All"
        if f=="All": return True
        if self.current_view=="Links":
            if f=="Has DNS": return r.get("dns_servers") not in {"","—"}
            if f=="Default Route": return r.get("default_route")=="Yes"
            if f=="DNSSEC Enabled": return str(r.get("dnssec","")).split(" · ",1)[0] not in {"","—","no"}
        elif self.current_view=="Domains": return r.get("kind")==f
        elif self.current_view=="Cache" and f.startswith("Type: "): return str(r.get("type"))==f[6:]
        elif self.current_view=="Statistics": return r.get("group")==f
        return True

    def _search_blob(self,r):
        if self.current_view=="Global": extras=[(self.snapshot.get("nsswitch") or {}).get("hosts","")] 
        else: extras=[]
        return " ".join(str(v) for v in list(r.values())+extras if not isinstance(v,(dict,list,tuple))).lower()

    def apply_filter(self,*_):
        self.settings.setValue(self._settings_key("filter"),self.filter_combo.currentText() or "All")
        query=self.search.text().strip().lower(); all_records=self.records_by_view.get(self.current_view,[]); old=self._current_identity(); visible=[r for r in all_records if self._match_filter(r) and (not query or query in self._search_blob(r))]; self.visible_records=visible; self._populate_table(visible,old)
        total_names = {
            "Global": "Global Records", "Links": "Links", "Domains": "Domains",
            "Cache": "Cache Entries", "Statistics": "Statistics",
        }
        self.total_label.setText(f"Total {total_names[self.current_view]}: {len(all_records)}")
        if len(visible)==len(all_records): self.filter_status.setText(f"{len(visible)} records")
        else: self.filter_status.setText(f"{len(visible)} of {len(all_records)} records")
        if not visible: self.info.clear()

    def _identity(self,r):
        if self.current_view=="Global": return ("global",r.get("backend"))
        if self.current_view=="Links": return ("link",r.get("ifindex"))
        if self.current_view=="Domains": return ("domain",r.get("ifindex"),r.get("domain_raw"),r.get("kind"))
        if self.current_view=="Cache": return ("cache",r.get("scope"),r.get("name"),r.get("type"),r.get("data"))
        return ("stat",r.get("group"),r.get("metric"))

    def _current_identity(self):
        r=self._current_record(); return self._identity(r) if r else None

    def _populate_table(self,records,select_identity=None):
        cols=VIEW_COLUMNS[self.current_view]; self.table.setSortingEnabled(False); self.table.setRowCount(len(records)); selected_row=-1
        numeric=NUMERIC_BY_VIEW.get(self.current_view,set())
        for row,r in enumerate(records):
            r["_identity"]=self._identity(r)
            if select_identity and r["_identity"]==select_identity:selected_row=row
            for col,(cid,_label,_width,align) in enumerate(cols):
                value=r.get(cid,""); text="" if value is None else str(value)
                if cid in numeric and isinstance(value,(int,float)): item=NumericTableWidgetItem(text,value)
                else:item=QTableWidgetItem(text)
                item.setData(Qt.ItemDataRole.UserRole,row)
                if align=="right":item.setTextAlignment(Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(row,col,item)
        self.table.setSortingEnabled(True); header=self.table.horizontalHeader(); self.table.sortItems(header.sortIndicatorSection(),header.sortIndicatorOrder())
        if records:
            if selected_row<0:selected_row=0
            # sorting may move the selected row, so find identity again after sort
            target=select_identity or self._identity(records[selected_row])
            for rr in range(self.table.rowCount()):
                idx=self.table.item(rr,0).data(Qt.ItemDataRole.UserRole) if self.table.item(rr,0) else None
                if isinstance(idx,int) and 0<=idx<len(records) and self._identity(records[idx])==target:
                    self.table.selectRow(rr); break
        else:self.info.clear()
        self._style_cache_rows()

    def _current_record(self):
        row=self.table.currentRow()
        if row<0 or row>=self.table.rowCount():return None
        item=self.table.item(row,0); idx=item.data(Qt.ItemDataRole.UserRole) if item else None
        if isinstance(idx,int) and 0<=idx<len(self.visible_records): return self.visible_records[idx]
        return None

    def _selection_changed(self):
        r=self._current_record()
        if not r: self.info.clear(); return
        if self.current_view=="Global": self._meta_global(r)
        elif self.current_view=="Links": self._meta_link(r)
        elif self.current_view=="Domains": self._meta_domain(r)
        elif self.current_view=="Cache": self._meta_cache(r)
        else:self._meta_stat(r)
        self._reset_info_top()

    def _meta_global(self,r):
        s=self.snapshot; m=r.get("manager") or {}; rc=s.get("resolv_conf") or {}; ns=s.get("nsswitch") or {}; self.info.clear(); self._section("RESOLVER"); self._kv("Backend",r.get("backend")); self._kv("systemd-resolved active","Yes" if s.get("resolved_active") else "No"); self._kv("Acquired",s.get("acquired","Not reported"));
        if s.get("owner"):self._kv("Unique D-Bus Owner",s.get("owner"))
        self._section("DNS SERVERS"); self._kv("System-wide",r.get("dns_servers")); self._kv("Current",r.get("current_dns"));
        if m:
            self._kv("All configured",r.get("all_dns_servers")); self._kv("Fallback",", ".join(format_server(x,include_scope=True) for x in m.get("fallback_dns") or []) or "—")
        self._section("DOMAINS"); self._kv("Search Domains",r.get("search_domains")); self._kv("Route-only Domains",r.get("route_domains"));
        self._section("PROTOCOLS"); self._kv("LLMNR",m.get("llmnr") or "Not exposed"); self._kv("MulticastDNS",m.get("mdns") or "Not exposed"); self._kv("DNS-over-TLS",m.get("dot") or "Not exposed"); self._kv("DNS Stub Listener",m.get("stub_listener") or "Not exposed")
        self._section("DNSSEC"); self._kv("Mode",m.get("dnssec") or "Not exposed"); self._kv("Currently Supported","Yes" if m.get("dnssec_supported") is True else "No" if m.get("dnssec_supported") is False else "Not exposed"); self._kv("Negative Trust Anchors",", ".join(str(x) for x in m.get("nta") or []) or "—")
        self._section("RESOLV.CONF"); self._kv("Path",rc.get("path")); self._kv("Mode",m.get("resolv_conf_mode") or rc.get("kind") or "Unknown"); self._kv("Symlink Target",rc.get("target") or "—"); self._kv("Nameservers",", ".join(rc.get("nameservers") or []) or "—"); self._kv("Search",", ".join(rc.get("search") or []) or "—"); self._kv("Options",", ".join(rc.get("options") or []) or "—")
        self._section("NAME SERVICE CONTEXT"); self._kv("hosts:",ns.get("hosts") or "Not exposed"); self._kv("Source",ns.get("path") or "/etc/nsswitch.conf"); self._section("RELATED INSPECTOR"); self._kv("D-Bus Inspector",SPECIALIST_CONTEXT["D-Bus Inspector"]); self._section("SOURCE"); self._kv("Primary","org.freedesktop.resolve1 Manager properties" if s.get("resolved_active") else "/etc/resolv.conf + /etc/nsswitch.conf"); self._kv("Safety","No resolver query or configuration method is called.")

    def _meta_link(self,r):
        l=r.get("link") or {}; self.info.clear(); self._section("LINK"); self._kv("Index",r.get("ifindex")); self._kv("Interface",r.get("interface")); self._kv("Object Path",l.get("path")); self._kv("Resolver Scopes Mask",l.get("scopes_mask"));
        self._section("DNS"); self._kv("Configured Servers",r.get("dns_servers")); self._kv("Current Server",r.get("current_dns"));
        self._section("DOMAINS");
        domains=l.get("domains") or []; self._kv("Count",len(domains));
        for i,d in enumerate(domains,1): self._kv(f"Domain {i}",( "~" if d.get("route_only") else "") + str(d.get("domain") or "."))
        self._section("ROUTING"); self._kv("Default Route for DNS",r.get("default_route")); self._kv("Meaning","Whether this link may be used for names not matched by a more specific resolver routing domain.")
        self._section("PROTOCOLS"); self._kv("LLMNR",l.get("llmnr") or "Not exposed"); self._kv("MulticastDNS",l.get("mdns") or "Not exposed"); self._kv("DNS-over-TLS",l.get("dot") or "Not exposed")
        self._section("DNSSEC"); self._kv("Mode",l.get("dnssec") or "Not exposed"); self._kv("Supported","Yes" if l.get("dnssec_supported") is True else "No" if l.get("dnssec_supported") is False else "Not exposed"); self._kv("Negative Trust Anchors",", ".join(str(x) for x in l.get("nta") or []) or "—")
        self._section("SOURCE"); self._kv("Interface","org.freedesktop.resolve1.Link"); self._kv("Destination",self.snapshot.get("owner") or "Not available"); self._kv("Acquired",self.snapshot.get("acquired","Not reported"))

    def _meta_domain(self,r):
        self.info.clear(); self._section("DOMAIN"); self._kv("Name",r.get("domain")); self._kv("Kind",r.get("kind")); self._kv("Scope",r.get("scope")); self._kv("Link",r.get("interface"));
        self._section("ROUTING"); self._kv("Default Route",r.get("default_route")); self._kv("Current DNS Server",r.get("dns_server")); self._kv("Route-only","Yes" if r.get("route_only") else "No");
        if r.get("domain")=="~.": self._kv("Special Meaning","Catch-all route-only domain; it can make this resolver scope preferred for otherwise unmatched DNS lookups.")
        self._section("SOURCE"); self._kv("Primary","org.freedesktop.resolve1.Manager.Domains" if self.snapshot.get("resolved_active") else "/etc/resolv.conf search/domain"); self._kv("Acquired",self.snapshot.get("acquired","Not reported"))

    def _meta_cache(self,r):
        self.info.clear(); self._section("CACHE ENTRY"); self._kv("Name",r.get("name")); self._kv("RR Type",r.get("type")); self._kv("Record Data",r.get("data") or "—");
        self._section("SCOPE"); self._kv("Scope",r.get("scope")); self._kv("Protocol",r.get("protocol") or "Not reported"); self._kv("DNSSEC Mode",r.get("dnssec") or "Not reported"); self._kv("DNS-over-TLS Mode",r.get("dot") or "Not reported");
        if r.get("until") not in {"",None}: self._kv("Backend Expiry Counter",r.get("until"))
        self._section("SOURCE"); self._kv("Acquisition","resolvectl show-cache (read-only cache dump)"); self._kv("Access",self._cache_access_method or "Not reported"); self._kv("Safety","Used only after systemd-resolved was already observed running and the user explicitly requested a scan; no flush/reset/query/monitor command is invoked.")

    def _meta_stat(self,r):
        self.info.clear(); self._section("STATISTIC"); self._kv("Group",r.get("group")); self._kv("Metric",r.get("metric")); self._kv("Value",r.get("value")); self._kv("Meaning",r.get("meaning")); self._section("SEMANTICS"); self._kv("Snapshot","Cumulative/current resolver statistic; Resolver Inspector does not derive rates."); self._kv("Reset","Not available — ResetStatistics is never called."); self._section("SOURCE"); self._kv("Primary","org.freedesktop.resolve1.Manager statistics properties"); self._kv("Acquired",self.snapshot.get("acquired","Not reported"))

    def refresh_active(self):
        old=self._current_identity()
        if self.current_view=="Cache":
            if self._cache_process is not None:
                return
            # Scan is an explicit action. The ordinary path never asks for credentials;
            # On authorizes only this user-triggered read of the Cache.
            interactive = self._cache_access_state == "on"
            self._collect_snapshot()
            self._start_cache_scan(interactive=interactive)
            return
        self._collect_snapshot(); self._configure_filter(); self.apply_filter();
        if old:
            for row in range(self.table.rowCount()):
                item=self.table.item(row,0); idx=item.data(Qt.ItemDataRole.UserRole) if item else None
                if isinstance(idx,int) and 0<=idx<len(self.visible_records) and self._identity(self.visible_records[idx])==old: self.table.selectRow(row); break

    def open_options(self): ResolverOptionsDialog(self).exec()

    def export_current_view(self):
        records=[]
        for r in self.records_by_view.get(self.current_view,[]):
            clean={}
            for cid,_label,*_ in VIEW_COLUMNS[self.current_view]: clean[cid]=r.get(cid,"")
            records.append(clean)
        if not records: QMessageBox.information(self,"Export","There is no acquired data in the current view to export."); return
        sections={
            "Backend": "systemd-resolved" if self.snapshot.get("resolved_active") else "Traditional resolv.conf / NSS fallback",
            "Acquired": self.snapshot.get("acquired","Not reported"),
            "Safety": "Export contains only already-acquired snapshot data and never performs resolver queries, refreshes, cache reads or configuration changes.",
        }
        path=export_records_dialog(self,f"{APPLET_NAME} — {self.current_view}",records,columns=VIEW_COLUMNS[self.current_view],sections=sections)
        if path is not None:self.set_status(f"Exported current {self.current_view} snapshot to {path}.")


def create_applet(parent=None):
    return ResolverInspectorTab(parent)
