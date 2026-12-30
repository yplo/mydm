// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The MyDM window: the tabs `mdm_ui_core::info` builds (Status, Settings, Settings sync, About), in
// a sidebar as in System Settings.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Kirigami.ApplicationWindow {
    id: root

    property var tabs: []
    property string shown: ""
    property string current: startWith
    property string problem: ""
    // "Only on this device" of the settings sync tab.
    property bool here: false
    readonly property var tab: tabs.find(t => t.id === current) ?? tabs[0] ?? null

    readonly property Check check: Check { onOver: root.load(true) }

    title: "MyDM"
    width: Kirigami.Units.gridUnit * 46
    height: Kirigami.Units.gridUnit * 38
    minimumWidth: Kirigami.Units.gridUnit * 20
    minimumHeight: Kirigami.Units.gridUnit * 20
    pageStack.globalToolBar.style: Kirigami.ApplicationHeaderStyle.ToolBar

    function load(always) {
        agent.ask({ op: "info" }, a => {
            problem = a.error ?? ""
            const text = JSON.stringify(a.tabs ?? [])
            // Unchanged: leave the page, its scroll position and the focus alone.
            if (!a.error && (always || text !== shown)) {
                const at = view.contentY
                shown = text
                tabs = a.tabs
                view.contentY = Math.min(at, Math.max(0, view.contentHeight - view.height))
            }
        })
    }

    // Run an action of the tray, then read the window again: a switch that failed goes back.
    function act(question, wait) {
        agent.ask(question, () => { later.interval = wait; later.restart() })
    }

    function press(button) {
        if (button.action === "sync_now")
            check.start()
        else if (button.action === "open_store")
            agent.ask({ op: "store" }, null)
        else if (button.action === "open" && agent.now({ op: "link", url: button.link }).ok)
            Qt.openUrlExternally(button.link)
    }

    function toneColor(tone) {
        return ({
            good: Kirigami.Theme.positiveTextColor,
            attention: Kirigami.Theme.neutralTextColor,
            busy: Kirigami.Theme.activeTextColor
        })[tone] ?? Kirigami.Theme.textColor
    }

    // Breeze's icon for one of `mdm_ui_core::info::ICONS`.
    function symbol(icon) {
        return ({
            status: "security-high-symbolic", shield: "security-high-symbolic",
            gear: "configure-symbolic", policy: "configure-symbolic",
            sync: "view-refresh-symbolic", clock: "clock-symbolic", warning: "data-warning-symbolic",
            server: "network-server-symbolic", network: "network-connect-symbolic",
            device: "computer-symbolic", phone: "call-start-symbolic", mail: "mail-message-symbolic",
            web: "internet-services-symbolic", app: "applications-all-symbolic",
            certificate: "application-certificate-symbolic", lock: "lock-symbolic",
            update: "update-none-symbolic", picture: "viewimage-symbolic", person: "user-symbolic",
            terminal: "dialog-scripts-symbolic", code: "code-context-symbolic",
            storage: "drive-harddisk-symbolic", bookmark: "bookmarks-symbolic",
            game: "input-gamepad-symbolic"
        })[icon] ?? "help-about-symbolic"
    }

    Component.onCompleted: load(false)

    Agent { id: agent }
    Timer { interval: 15000; repeat: true; running: true; onTriggered: root.load(false) }
    Timer { id: later; onTriggered: root.load(true) }

    globalDrawer: Kirigami.OverlayDrawer {
        edge: Qt.application.layoutDirection === Qt.RightToLeft ? Qt.RightEdge : Qt.LeftEdge
        modal: root.width < Kirigami.Units.gridUnit * 34
        onModalChanged: drawerOpen = !modal
        drawerOpen: !modal
        handleVisible: modal
        width: Kirigami.Units.gridUnit * 12
        padding: 0
        Kirigami.Theme.colorSet: Kirigami.Theme.View
        contentItem: ColumnLayout {
            spacing: 0
            Repeater {
                model: root.tabs
                QQC2.ItemDelegate {
                    required property var modelData
                    text: modelData.title
                    icon.name: root.symbol(modelData.icon)
                    highlighted: root.tab?.id === modelData.id
                    Layout.fillWidth: true
                    onClicked: root.current = modelData.id
                }
            }
            Item { Layout.fillHeight: true }
        }
    }

    pageStack.initialPage: Kirigami.Page {
        title: root.tab?.title ?? "MyDM"
        padding: 0
        header: Kirigami.InlineMessage {
            visible: root.problem !== ""
            type: Kirigami.MessageType.Error
            position: Kirigami.InlineMessage.Position.Header
            text: root.problem
        }

        QQC2.ScrollView {
            anchors.fill: parent
            contentWidth: availableWidth
            Flickable {
                id: view
                contentHeight: column.implicitHeight + Kirigami.Units.gridUnit * 2
                clip: true

                ColumnLayout {
                    id: column
                    x: (view.width - width) / 2
                    y: Kirigami.Units.gridUnit
                    width: Math.min(view.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 36)
                    spacing: Kirigami.Units.largeSpacing

                    Kirigami.Heading {
                        text: root.tab?.headline ?? ""
                        textFormat: Text.PlainText
                        visible: text !== ""
                        color: root.toneColor(root.tab?.tone)
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }

                    Repeater {
                        model: (root.tab?.sections ?? []).filter(s => s.rows.length > 0)
                        ColumnLayout {
                            id: section
                            required property var modelData
                            spacing: Kirigami.Units.smallSpacing
                            Kirigami.Heading {
                                level: 4
                                text: section.modelData.title ?? ""
                                textFormat: Text.PlainText
                                visible: text !== ""
                                Layout.fillWidth: true
                            }
                            Kirigami.AbstractCard {
                                Layout.fillWidth: true
                                padding: 0
                                contentItem: ColumnLayout {
                                    spacing: 0
                                    Repeater {
                                        model: section.modelData.rows
                                        ColumnLayout {
                                            id: line
                                            required property var modelData
                                            required property int index
                                            readonly property bool isLong: (modelData.value ?? "").length > 40 || !!modelData.switch
                                            spacing: 0
                                            Kirigami.Separator {
                                                visible: line.index > 0
                                                Layout.fillWidth: true
                                            }
                                            RowLayout {
                                                Layout.margins: Kirigami.Units.largeSpacing
                                                spacing: Kirigami.Units.largeSpacing
                                                Kirigami.Icon {
                                                    id: icon
                                                    readonly property int size: line.modelData.picture
                                                        ? Kirigami.Units.iconSizes.medium : Kirigami.Units.iconSizes.smallMedium
                                                    visible: !!(line.modelData.icon || line.modelData.picture)
                                                    source: root.symbol(line.modelData.icon)
                                                    implicitWidth: size
                                                    implicitHeight: size
                                                    Component.onCompleted: {
                                                        if (line.modelData.picture)
                                                            agent.ask({ op: "icon", id: line.modelData.picture, name: line.modelData.label },
                                                                a => { if (icon && a.url) icon.source = a.url })
                                                    }
                                                }
                                                ColumnLayout {
                                                    spacing: 0
                                                    Layout.fillWidth: true
                                                    QQC2.Label {
                                                        text: line.modelData.label
                                                        textFormat: Text.PlainText
                                                        wrapMode: Text.Wrap
                                                        Layout.fillWidth: true
                                                    }
                                                    QQC2.Label {
                                                        text: line.modelData.value ?? ""
                                                        textFormat: Text.PlainText
                                                        visible: line.isLong && text !== ""
                                                        opacity: 0.7
                                                        wrapMode: Text.Wrap
                                                        Layout.fillWidth: true
                                                    }
                                                }
                                                Kirigami.SelectableLabel {
                                                    text: line.modelData.value ?? ""
                                                    textFormat: Text.PlainText
                                                    visible: !line.isLong && text !== ""
                                                    color: root.toneColor(line.modelData.tone)
                                                }
                                                QQC2.Switch {
                                                    visible: !!line.modelData.switch
                                                    checked: line.modelData.switch?.on ?? false
                                                    Accessible.name: line.modelData.label
                                                    onToggled: {
                                                        enabled = false
                                                        root.act({ op: "choose", part: line.modelData.switch.part, on: checked, here: root.here }, 1000)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    QQC2.CheckBox {
                        text: root.tab?.choice_scope ?? ""
                        visible: text !== ""
                        checked: root.here
                        onToggled: root.here = checked
                    }
                    CheckLine {
                        check: root.check
                        // Beside its button, which only one tab has.
                        visible: root.check.text !== "" && (root.tab?.buttons ?? []).some(b => b.action === "sync_now")
                        Layout.fillWidth: true
                    }
                    Flow {
                        spacing: Kirigami.Units.largeSpacing
                        Layout.fillWidth: true
                        Repeater {
                            // `apply_now` is for Windows.
                            model: (root.tab?.buttons ?? []).filter(b => ["sync_now", "open_store", "open"].includes(b.action))
                            QQC2.Button {
                                required property var modelData
                                readonly property bool syncs: modelData.action === "sync_now"
                                text: (syncs && root.check.word) || modelData.label
                                enabled: !syncs || !root.check.busy
                                icon.name: ({ sync_now: "view-refresh", open_store: "mydm" })[modelData.action] ?? "internet-services"
                                onClicked: root.press(modelData)
                            }
                        }
                    }
                }
            }
        }
    }
}
