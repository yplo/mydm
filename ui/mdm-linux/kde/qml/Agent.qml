// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Asks the Rust part (`src/api.rs`): `ask({op: …}, answer => …)`, or `now({op: …})` for quick ones.
import QtQml

QtObject {
    id: agent

    property var waiting: ({})
    readonly property var words: now({ op: "words" })

    function tr(english) { return words[english] ?? english }

    function now(question) { return JSON.parse(backend.now(JSON.stringify(question)) || "{}") }

    function ask(question, then) {
        waiting[backend.ask(JSON.stringify(question))] = then
    }

    readonly property Connections answers: Connections {
        target: backend
        function onAnswered(id, json) {
            const then = agent.waiting[id]
            delete agent.waiting[id]
            if (then)
                then(JSON.parse(json || "{}"))
        }
    }
}
