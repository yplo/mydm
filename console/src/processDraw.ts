// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Draws a Mermaid flowchart. Only the flowchart part of Mermaid is bundled (`mermaid` itself brings every
// kind of diagram), and processView.tsx imports this file when a diagram is first opened, never before.
import mermaid from "@mermaid-js/mermaid-base";
import { flowchart } from "@mermaid-js/diagram-flowchart";

const ready = mermaid.registerPlugins([flowchart]);

/** Colours of the current theme for the drawing (style.css). */
function themeVariables(): Record<string, string> {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return { fontFamily: v("--sans"), fontSize: "14px", textColor: v("--text"), lineColor: v("--muted"), clusterBkg: v("--surface-2"), clusterBorder: v("--line"), edgeLabelBackground: v("--surface"), titleColor: v("--text-2") };
}

export async function draw(id: string, source: string): Promise<string> {
  await ready;
  mermaid.initialize({ securityLevel: "strict", theme: "base", themeVariables: themeVariables(), flowchart: { curve: "basis", nodeSpacing: 24, rankSpacing: 28, wrappingWidth: 230, useMaxWidth: false } });
  return (await mermaid.render(id, source)).svg;
}
