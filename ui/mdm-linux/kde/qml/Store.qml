// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The App Store: filters, the history and categories in the sidebar, as in Discover, and one card per app.
// More apps load while scrolling.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Kirigami.ApplicationWindow {
    id: root

    readonly property int pageSize: 48
    property string filter: "all"
    property string category: ""
    property string query: startWith
    property bool unapproved: false
    property bool unapprovedAllowed: false
    // The words of Install all updates, while it shows (All and Updates only).
    property string updateAll: ""
    property bool updating: false
    property bool history: false
    property var categories: []
    property var counts: ({})
    property int total: 0
    property string icons: ""
    property string empty: ""
    property bool loading: true
    // Counts loads, so a late answer to an earlier question is dropped.
    property int turn: 0
    // Pictures already fetched, by app.
    property var pictures: ({})

    // The list comes again once the agent has read the policy.
    readonly property Check check: Check { onOver: root.reloadInPlace() }

    title: agent.tr("App Store")
    width: Kirigami.Units.gridUnit * 56
    height: Kirigami.Units.gridUnit * 40
    minimumWidth: Kirigami.Units.gridUnit * 20
    minimumHeight: Kirigami.Units.gridUnit * 20
    pageStack.globalToolBar.style: Kirigami.ApplicationHeaderStyle.ToolBar

    function filterTitle() {
        if (history)
            return agent.tr("History")
        if (unapproved)
            return agent.tr("Unapproved apps")
        if (category !== "")
            return categories.find(c => c.id === category)?.name ?? ""
        return agent.tr({ installed: "Installed", available: "Available", updates: "Updates" }[filter] ?? "All")
    }

    function choose(newFilter, newCategory, newUnapproved, newHistory) {
        if (history !== !!newHistory)
            apps.clear()
        history = !!newHistory
        filter = newFilter
        category = newCategory
        unapproved = newUnapproved
        reload()
    }

    function reload() {
        // Only over the store's own lists; their answer shows it again.
        if (unapproved || history)
            updateAll = ""
        if (unapproved) {
            apps.clear()
            loadCatalog(0)
        } else {
            load(pageSize)
        }
    }

    function reloadInPlace() {
        if (unapproved)
            reload()
        else
            load(Math.max(apps.count, pageSize))
    }

    function more() {
        if (loading || apps.count >= total)
            return
        if (unapproved)
            loadCatalog(apps.count)
        else
            load(apps.count + pageSize)
    }

    function nextTurn() {
        again.stop()
        loading = true
        return ++turn
    }

    // The first `limit` apps of the view; what is shown stays until the answer is there.
    // `quiet`: a look by itself, without the waiting sign.
    function load(limit, quiet) {
        const mine = nextTurn()
        loading = !quiet
        agent.ask({
            op: history ? "history" : "list", query: query, limit: limit, filter: filter,
            category: category === "" ? null : category
        }, a => {
            if (mine !== turn)
                return
            loading = false
            again.interval = 5000
            updateAll = a.update_all ?? ""
            if (a.error) {
                apps.clear()
                empty = a.error
                // The agent may just be starting again.
                if (!history)
                    again.start()
                return
            }
            if (a.counts) {
                icons = a.icons ?? ""
                counts = a.counts
                if (JSON.stringify(categories) !== JSON.stringify(a.categories))
                    categories = a.categories
                unapprovedAllowed = a.unapproved
            }
            // Its last app went: back to all of them.
            if (a.gone) {
                choose("all", "", false)
                return
            }
            total = a.total
            empty = a.empty ?? ""
            show(a.apps)
            if (!history) {
                again.interval = a.busy ? 1000 : 5000
                again.start()
            }
        })
    }

    function loadCatalog(offset) {
        const mine = nextTurn()
        agent.ask({ op: "catalog", query: query, offset: offset }, a => {
            if (mine !== turn)
                return
            loading = false
            empty = a.error ?? a.empty ?? ""
            if (a.error) {
                apps.clear()
                return
            }
            total = a.total
            for (const x of a.apps)
                apps.append(x)
        })
    }

    // Cards already there are updated in place, so nothing jumps or loses focus.
    function show(list) {
        for (let i = 0; i < list.length; i++) {
            if (i >= apps.count)
                apps.append(list[i])
            else if (apps.get(i).id === list[i].id)
                apps.set(i, list[i])
            else {
                apps.remove(i, apps.count - i)
                apps.append(list[i])
            }
        }
        if (apps.count > list.length)
            apps.remove(list.length, apps.count - list.length)
    }

    function act(index) {
        const a = apps.get(index)
        details.close()
        if (a.package !== "") {
            request.app = a.id
            request.wanted = a.package
            request.title = agent.tr("Request {name}").replace("{name}", () => a.name)
            reason.text = ""
            request.open()
            return
        }
        if (a.restart) {
            restart.ask(false)
            return
        }
        agent.ask({ op: "install", id: a.id }, r => {
            if (r.error)
                showPassiveNotification(r.error, "long")
            reloadInPlace()
        })
    }

    // Ask for every update the policy leaves to the person; the cards then show them installing.
    function installUpdates() {
        updating = true
        agent.ask({ op: "install_updates" }, r => {
            updating = false
            if (r.error)
                showPassiveNotification(r.error, "long")
            reloadInPlace()
        })
    }

    // The heading of a day: a word (today, yesterday), or a date as this language writes it.
    function dayTitle(day) {
        const d = day.match(/^(\d+)-(\d+)-(\d+)$/)
        return d ? new Date(d[1], d[2] - 1, d[3])
            .toLocaleDateString(Qt.locale(agent.words["about.lang"]), Locale.LongFormat) : day
    }

    Component.onCompleted: reload()

    Agent { id: agent }
    ListModel { id: apps }
    // Look again by itself: shortly while something installs, so the bars move, else now and then,
    // because an install can also start elsewhere (a required app, the tray).
    Timer { id: again; interval: 1000; onTriggered: root.load(Math.max(apps.count, root.pageSize), true) }

    component SideItem: QQC2.ItemDelegate {
        property int count: 0
        Layout.fillWidth: true
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing
            Kirigami.Icon {
                source: parent.parent.icon.name
                visible: source != ""
                implicitWidth: Kirigami.Units.iconSizes.smallMedium
                implicitHeight: Kirigami.Units.iconSizes.smallMedium
            }
            QQC2.Label {
                text: parent.parent.text
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            QQC2.Label {
                text: parent.parent.count
                visible: parent.parent.count > 0
                opacity: 0.7
            }
        }
        Accessible.name: count > 0 ? text + ", " + count : text
    }

    globalDrawer: Kirigami.OverlayDrawer {
        id: side
        edge: Qt.application.layoutDirection === Qt.RightToLeft ? Qt.RightEdge : Qt.LeftEdge
        // Beside the apps when there is room, else opened with the button in the toolbar.
        modal: root.width < Kirigami.Units.gridUnit * 40
        onModalChanged: drawerOpen = !modal
        drawerOpen: !modal
        handleVisible: modal
        width: Kirigami.Units.gridUnit * 13
        padding: 0
        Kirigami.Theme.colorSet: Kirigami.Theme.View

        contentItem: ColumnLayout {
            spacing: 0
            QQC2.ToolBar {
                Layout.fillWidth: true
                implicitHeight: root.pageStack.globalToolBar.preferredHeight
                contentItem: Kirigami.SearchField {
                    id: search
                    text: root.query
                    placeholderText: agent.tr("Search apps")
                    delaySearch: true
                    autoAccept: true
                    onAccepted: {
                        const q = text.trim()
                        if (q !== root.query) {
                            root.query = q
                            root.reload()
                        }
                    }
                }
            }
            QQC2.ScrollView {
                id: sideScroll
                Layout.fillWidth: true
                Layout.fillHeight: true
                contentWidth: availableWidth
                ColumnLayout {
                    width: sideScroll.availableWidth
                    spacing: 0
                    Repeater {
                        model: [
                            { id: "all", word: "All", icon: "applications-all-symbolic" },
                            { id: "installed", word: "Installed", icon: "checkmark-symbolic" },
                            { id: "available", word: "Available", icon: "download-symbolic" },
                            { id: "updates", word: "Updates", icon: "update-none-symbolic" }
                        ]
                        SideItem {
                            required property var modelData
                            text: agent.tr(modelData.word)
                            icon.name: modelData.icon
                            count: root.counts[modelData.id] ?? 0
                            highlighted: !root.unapproved && !root.history && root.category === "" && root.filter === modelData.id
                            onClicked: root.choose(modelData.id, "", false)
                        }
                    }
                    SideItem {
                        text: agent.tr("History")
                        icon.name: "view-history"
                        highlighted: root.history
                        onClicked: root.choose("all", "", false, true)
                    }
                    SideItem {
                        visible: root.unapprovedAllowed
                        text: agent.tr("Unapproved apps")
                        icon.name: "question-symbolic"
                        highlighted: root.unapproved
                        onClicked: root.choose("all", "", true)
                    }
                    Kirigami.ListSectionHeader {
                        visible: root.categories.length > 0
                        text: agent.tr("Categories")
                        Layout.fillWidth: true
                    }
                    Repeater {
                        model: root.categories
                        SideItem {
                            required property var modelData
                            text: modelData.name
                            count: modelData.count
                            highlighted: !root.unapproved && root.category === modelData.id
                            onClicked: root.choose("all", modelData.id, false)
                        }
                    }
                }
            }
        }
    }

    pageStack.initialPage: Kirigami.ScrollablePage {
        title: root.filterTitle()
        actions: [
            Kirigami.Action {
                text: root.check.word || agent.tr("Refresh")
                icon.name: "view-refresh"
                shortcut: StandardKey.Refresh
                enabled: !root.check.busy
                onTriggered: root.check.start()
            },
            Kirigami.Action {
                text: agent.tr("About MyDM")
                icon.name: "help-about"
                displayHint: Kirigami.DisplayHint.AlwaysHide
                onTriggered: about.open()
            }
        ]
        header: ColumnLayout {
            spacing: 0
            CheckLine {
                check: root.check
                Layout.fillWidth: true
            }
            Kirigami.InlineMessage {
                visible: root.unapproved || root.history
                position: Kirigami.InlineMessage.Position.Header
                text: root.history
                    ? agent.tr("What was installed, updated and removed on this device in the last year.")
                    : agent.tr("These apps aren't approved for this device. You can ask IT for one.")
                Layout.fillWidth: true
            }
            QQC2.Button {
                visible: !root.unapproved && !root.history && root.updateAll !== ""
                text: root.updateAll
                icon.name: "system-software-update"
                highlighted: true
                enabled: !root.updating
                onClicked: root.installUpdates()
                Layout.margins: Kirigami.Units.smallSpacing
            }
        }

        Kirigami.CardsListView {
            id: view
            model: apps
            onAtYEndChanged: if (atYEnd) root.more()
            section.property: root.history ? "day" : ""
            section.delegate: Kirigami.ListSectionHeader {
                required property string section
                width: ListView.view.width - ListView.view.leftMargin - ListView.view.rightMargin
                text: root.dayTitle(section)
            }
            Kirigami.PlaceholderMessage {
                anchors.centerIn: parent
                width: parent.width - Kirigami.Units.gridUnit * 4
                visible: apps.count === 0 && !root.loading && root.empty !== ""
                icon.name: "mydm"
                text: root.empty
            }
            QQC2.BusyIndicator {
                anchors.centerIn: parent
                visible: apps.count === 0 && root.loading
            }

            delegate: Kirigami.AbstractCard {
                id: card
                required property int index
                required property var model
                // The history has nothing more to say than its line.
                showClickFeedback: !root.history
                activeFocusOnTab: !root.history
                Accessible.name: model.name + ", " + model.state
                onClicked: if (!root.history) details.show(index)
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                contentItem: Item {
                    implicitHeight: row.implicitHeight
                    implicitWidth: row.implicitWidth
                    RowLayout {
                        id: row
                        anchors.fill: parent
                        spacing: Kirigami.Units.largeSpacing
                        Image {
                            Layout.preferredWidth: Kirigami.Units.iconSizes.large
                            Layout.preferredHeight: Kirigami.Units.iconSizes.large
                            fillMode: Image.PreserveAspectFit
                            sourceSize: Qt.size(width * Screen.devicePixelRatio, height * Screen.devicePixelRatio)
                            smooth: true
                            readonly property string app: card.model.id + "|" + root.icons
                            onAppChanged: fetch()
                            Component.onCompleted: fetch()
                            function fetch() {
                                if (root.pictures[app]) {
                                    source = root.pictures[app]
                                    return
                                }
                                const asked = app
                                agent.ask({
                                    op: "icon", name: card.model.name, icons: root.icons || null,
                                    id: card.model.own ? card.model.id : null, category: card.model.category || null,
                                    package: card.model.package || null
                                }, a => {
                                    root.pictures[asked] = a.url
                                    // The card may show another app by now, or be gone.
                                    if (this && app === asked)
                                        source = a.url
                                })
                            }
                        }
                        ColumnLayout {
                            spacing: 0
                            Layout.fillWidth: true
                            Kirigami.Heading {
                                level: 3
                                text: card.model.name
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            QQC2.Label {
                                text: card.model.about
                                textFormat: Text.PlainText
                                visible: text !== ""
                                opacity: 0.7
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            QQC2.Label {
                                text: card.model.description
                                textFormat: Text.PlainText
                                visible: text !== ""
                                wrapMode: Text.Wrap
                                maximumLineCount: 2
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                        }
                        ColumnLayout {
                            Layout.maximumWidth: Kirigami.Units.gridUnit * 13
                            QQC2.Label {
                                text: card.model.state
                                textFormat: Text.PlainText
                                visible: text !== ""
                                wrapMode: Text.Wrap
                                horizontalAlignment: Text.AlignRight
                                Layout.fillWidth: true
                                color: ({
                                    good: Kirigami.Theme.positiveTextColor,
                                    attention: Kirigami.Theme.neutralTextColor,
                                    bad: Kirigami.Theme.negativeTextColor
                                })[card.model.tone] ?? Kirigami.Theme.textColor
                                HoverHandler { id: hover }
                                QQC2.ToolTip.text: card.model.note
                                QQC2.ToolTip.visible: hover.hovered && card.model.note !== ""
                            }
                            QQC2.ProgressBar {
                                visible: card.model.installing
                                indeterminate: card.model.percent < 0
                                value: Math.max(card.model.percent, 0) / 100
                                Layout.preferredWidth: Kirigami.Units.gridUnit * 9
                                Layout.alignment: Qt.AlignRight
                            }
                        }
                        QQC2.Button {
                            text: card.model.action
                            visible: text !== ""
                            icon.name: card.model.package !== "" ? "mail-message-new"
                                : card.model.restart ? "system-reboot"
                                : card.model.tone === "attention" ? "update-none" : "download"
                            // The same word on every card says little to a screen reader.
                            Accessible.name: text + ": " + card.model.name
                            onClicked: root.act(card.index)
                        }
                    }
                }
            }
        }
    }

    // An app's details, with its whole description. It follows the row while the app installs.
    Kirigami.Dialog {
        id: details
        property int index: -1
        property string app
        readonly property var row: index >= 0 && index < apps.count ? apps.get(index) : null
        readonly property bool here: row !== null && row.id === app
        title: agent.tr("Details")
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 32
        standardButtons: QQC2.Dialog.NoButton
        onHereChanged: if (!here) close()
        customFooterActions: [
            Kirigami.Action {
                visible: text !== ""
                text: details.here ? details.row.action : ""
                icon.name: "download"
                onTriggered: root.act(details.index)
            },
            Kirigami.Action {
                text: agent.tr("Close")
                icon.name: "dialog-close"
                onTriggered: details.close()
            }
        ]
        function show(i) {
            app = apps.get(i).id
            index = i
            open()
        }
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Image {
                    Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                    Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                    Layout.alignment: Qt.AlignTop
                    fillMode: Image.PreserveAspectFit
                    sourceSize: Qt.size(width * Screen.devicePixelRatio, height * Screen.devicePixelRatio)
                    source: details.visible ? root.pictures[details.app + "|" + root.icons] ?? "" : ""
                }
                ColumnLayout {
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    Kirigami.Heading {
                        text: details.here ? details.row.name : ""
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    Repeater {
                        model: details.here ? [details.row.about, details.row.state, details.row.note].filter(t => t !== "") : []
                        QQC2.Label {
                            required property string modelData
                            text: modelData
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            opacity: 0.8
                            Layout.fillWidth: true
                        }
                    }
                    QQC2.ProgressBar {
                        visible: details.here && details.row.installing
                        indeterminate: !details.here || details.row.percent < 0
                        value: details.here ? Math.max(details.row.percent, 0) / 100 : 0
                        Layout.fillWidth: true
                    }
                }
            }
            Kirigami.SelectableLabel {
                text: details.here ? details.row.description : ""
                textFormat: Text.PlainText
                visible: text !== ""
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            Repeater {
                model: details.here ? JSON.parse(details.row.facts) : []
                RowLayout {
                    id: fact
                    required property var modelData
                    QQC2.Label {
                        text: fact.modelData[0]
                        opacity: 0.7
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 8
                    }
                    Kirigami.SelectableLabel {
                        text: fact.modelData[1]
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
            }
            Kirigami.UrlButton {
                visible: details.here && details.row.website !== ""
                url: details.here ? details.row.website : ""
            }
        }
    }

    // Restart the computer, once the person said yes; once more when others are signed in too.
    Kirigami.PromptDialog {
        id: restart
        property bool others: false
        title: agent.tr("Restart the computer now?")
        subtitle: agent.tr(others
            ? "Somebody else is signed in too and would lose unsaved work. Restart anyway?"
            : "Save your work first. The installation goes on after the restart.")
        standardButtons: QQC2.Dialog.NoButton
        customFooterActions: [
            Kirigami.Action {
                text: agent.tr("Restart now")
                icon.name: "system-reboot"
                onTriggered: {
                    restart.close()
                    agent.ask({ op: "restart", others: restart.others }, a => {
                        if (a.others)
                            restart.ask(true)
                        else
                            root.showPassiveNotification(a.error ?? a.said, "long")
                    })
                }
            },
            Kirigami.Action {
                text: agent.tr("Cancel")
                icon.name: "dialog-cancel"
                onTriggered: restart.close()
            }
        ]
        function ask(withOthers) {
            others = withOthers
            open()
        }
    }

    // Ask IT for an app, with an optional reason.
    Kirigami.Dialog {
        id: request
        property string app
        property string wanted
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 22
        standardButtons: QQC2.Dialog.NoButton
        customFooterActions: [
            Kirigami.Action {
                text: agent.tr("Send request")
                icon.name: "mail-send"
                onTriggered: request.send()
            },
            Kirigami.Action {
                text: agent.tr("Cancel")
                icon.name: "dialog-cancel"
                onTriggered: request.close()
            }
        ]
        onOpened: reason.forceActiveFocus()
        function send() {
            close()
            const asked = app
            agent.ask({ op: "request", package: wanted, reason: reason.text }, a => {
                root.showPassiveNotification(a.error ?? a.said, "long")
                for (let i = 0; !a.error && i < apps.count; i++) {
                    if (apps.get(i).id === asked)
                        apps.set(i, { state: a.state, tone: "attention", note: "", action: "" })
                }
            })
        }
        QQC2.TextField {
            id: reason
            placeholderText: agent.tr("Why do you need it? (optional)")
            maximumLength: 500
            onAccepted: request.send()
        }
    }

    // About MyDM (NOTICE: legal notices name MyDM with its link).
    Kirigami.Dialog {
        id: about
        title: agent.tr("About MyDM")
        padding: Kirigami.Units.largeSpacing
        standardButtons: QQC2.Dialog.Close
        RowLayout {
            spacing: Kirigami.Units.largeSpacing
            Kirigami.Icon {
                source: "mydm"
                implicitWidth: Kirigami.Units.iconSizes.huge
                implicitHeight: Kirigami.Units.iconSizes.huge
            }
            ColumnLayout {
                Kirigami.Heading { text: "MyDM"; level: 2 }
                Repeater {
                    model: agent.words["about.lines"]
                    QQC2.Label { required property string modelData; text: modelData }
                }
                Kirigami.UrlButton {
                    text: agent.tr("Source code and license on GitHub")
                    url: agent.words["about.url"]
                }
            }
        }
    }
}
