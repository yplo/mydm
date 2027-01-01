// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Draws a Mermaid flowchart. Only the flowchart part of Mermaid is bundled (`mermaid` itself brings every
// kind of diagram), and processView.tsx imports this file when a diagram is first opened, never before.
import mermaid from "@mermaid-js/mermaid-base";
import { flowchart } from "@mermaid-js/diagram-flowchart";

const ready = mermaid.registerPlugins([flowchart]);

/** Space around the stages, and between a stage's frame and its title. */
const EDGE = 8;
const TITLE = 14;
/** Kept free at both sides, so an arrow that goes around a stage never runs along its frame. */
const ROOM = 16;
/** Below this width the chart keeps its size and scrolls (style.css, max-width: 700px). */
const PHONE = 640;

/** One look for every process: the stages are bands of the same width, the width of the place the chart is in
 *  or of the chart when that is wider, with their titles at the left. Mermaid alone fits a frame to its boxes. */
function band(svg: string, place: number): string {
  const doc = new DOMParser().parseFromString(svg, "image/svg+xml"); // i18n-ignore
  const root = doc.documentElement;
  const [x, y, w, h] = (root.getAttribute("viewBox") ?? "").split(" ").map(Number);
  if (!(w > 0 && h > 0)) return svg;
  const width = Math.max(w + 2 * ROOM, Math.floor(place));
  const left = x - (width - w) / 2;
  // A phone shows the middle of the chart first (`centre` in processView.tsx), so the titles stand there.
  const middle = place < PHONE;
  root.setAttribute("viewBox", [left, y, width, h].join(" "));
  root.setAttribute("width", String(width));
  for (const g of root.querySelectorAll(".cluster")) {
    g.querySelector("rect")?.setAttribute("x", String(left + EDGE));
    g.querySelector("rect")?.setAttribute("width", String(width - 2 * EDGE));
    const title = g.querySelector("text");
    title?.setAttribute("text-anchor", middle ? "middle" : "start");
    for (const e of title ? [title, ...title.querySelectorAll("tspan[x]")] : []) e.setAttribute("x", String(middle ? left + width / 2 : left + EDGE + TITLE));
    // Last, so above the arrows: its outline in the stage's colour keeps it readable where one passes.
    if (title) root.append(title);
  }
  return new XMLSerializer().serializeToString(root);
}

/** Draws a chart for a place of `width` pixels. The colours are in style.css (`.process-chart`), so an open
 *  chart follows the theme; only the sizes are set here. */
export async function draw(id: string, source: string, width: number): Promise<string> {
  await ready;
  const themeVariables = { fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--sans").trim(), fontSize: "14px" };
  mermaid.initialize({ securityLevel: "strict", theme: "base", themeVariables, flowchart: { curve: "basis", diagramPadding: EDGE, nodeSpacing: 20, rankSpacing: 28, padding: 10, minNodeWidth: 180, wrappingWidth: 180, groupTitlePosition: "top-left", useMaxWidth: false } });
  return band((await mermaid.render(id, source)).svg, width);
}
