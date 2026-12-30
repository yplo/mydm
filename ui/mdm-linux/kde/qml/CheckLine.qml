// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// How a check for changes goes: a turning ring and a line of text; a failure as a message that stays
// until the next try.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

ColumnLayout {
    id: line

    required property var check

    spacing: 0
    visible: check.text !== ""

    RowLayout {
        visible: !line.check.bad
        spacing: Kirigami.Units.smallSpacing
        Layout.fillWidth: true
        Layout.margins: Kirigami.Units.largeSpacing
        QQC2.BusyIndicator {
            visible: line.check.busy
            // Plasma's animation speed "instant".
            running: visible && Kirigami.Units.longDuration > 1
            implicitWidth: Kirigami.Units.iconSizes.small
            implicitHeight: Kirigami.Units.iconSizes.small
        }
        QQC2.Label {
            text: line.check.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Accessible.role: Accessible.StaticText
            Accessible.name: text
            Layout.fillWidth: true
        }
    }
    Kirigami.InlineMessage {
        visible: line.check.bad
        type: Kirigami.MessageType.Warning
        text: line.check.text
        Layout.fillWidth: true
        Layout.margins: Kirigami.Units.smallSpacing
    }
}
