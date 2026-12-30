// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A check for changes (`mdm_ui_core::refresh`): `start()` asks the agent for one, `text` says how it
// goes and how it ended.
import QtQml

QtObject {
    id: check

    property var look: null
    readonly property bool busy: look?.state === "busy"
    readonly property bool bad: look?.state === "failed" || look?.state === "refused"
    readonly property string text: look?.text ?? ""
    // The button's word meanwhile.
    readonly property string word: look?.button ?? ""

    signal over()

    function start() {
        if (!busy)
            take(agent.now({ op: "check" }).look)
    }

    function take(now) {
        const ran = busy
        look = now ?? null
        if (ran && !busy)
            over()
        if (look && !bad)
            again.start()
    }

    readonly property Timer again: Timer {
        interval: 300
        onTriggered: check.take(agent.now({ op: "checking" }).look)
    }
}
