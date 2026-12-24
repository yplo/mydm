// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Log forwarding's status line and warnings (syslogPanel.tsx).
import { describe, expect, it } from "vitest";
import { forwardingState, transportWarning, type Forwarding } from "./syslogPanel";

const f: Forwarding = { enabled: true, started_at: "2026-12-22T10:00:00Z", sent_total: 3, waiting: 0 };

describe("log forwarding", () => {
  it("says off, starting, sending and failing apart", () => {
    expect(forwardingState({ ...f, enabled: false }).value).toBe("exempt");
    expect(forwardingState({ ...f, started_at: null }).value).toBe("pending");
    expect(forwardingState(f).value).toBe("active");
    expect(forwardingState({ ...f, last_error: "connecting: refused" }).value).toBe("failed");
  });

  it("warns without TLS", () => {
    expect(transportWarning("tls")).toBeNull();
    expect(transportWarning("tcp")).toContain("TLS");
    expect(transportWarning("udp")).toContain("UDP");
  });
});
