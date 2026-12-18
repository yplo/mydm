// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the console says when the Windows agent packages have no Authenticode signature.

import { tj } from "./i18n";
import { unsignedState, type WindowsAgent } from "./oneLiners";
import { Note } from "./ui";

export function UnsignedAgentNote({ agent }: { agent?: WindowsAgent }) {
  const state = unsignedState(agent);
  if (!state || !agent) return null;
  const v = {
    packages: <span className="mono">{agent.unsigned.join(", ")}</span>,
    setting: <a href="#/settings/devices">Allow an unsigned Windows agent</a>, // i18n-ignore (the setting's title, which the server sends in English)
  };
  if (state === "allowed")
    return <Note>{tj("The Windows agent is not signed ({packages}). This server allows that ({setting}): the command shows a warning and installs it once its SHA-256 matches.", v)}</Note>;
  if (state === "partly")
    return <Note tone="bad">{tj("These Windows agent packages are not signed, so the command stops on computers that need them: {packages}. Publish signed packages, or an Owner allows unsigned ones with {setting}.", v)}</Note>;
  return <Note tone="bad">{tj("Windows computers can't be enrolled with a command yet: the Windows agent on this server is not signed ({packages}), and the install script refuses it. Publish a signed agent package, or an Owner allows unsigned ones with {setting}. Then generate the commands again.", v)}</Note>;
}
