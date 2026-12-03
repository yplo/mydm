// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { defaultsOn, detectOn, effectiveTarget, FEATURES, MINIMUM_TARGET_MB, plan, type Inputs, type Resources } from "./sizing";

const inputs = (o: Partial<Inputs> = {}): Inputs => ({ targetMb: 4096, devices: 500, internetMbps: 0, lanMbps: 0, diskMbps: 0, ...o });

// The lab container as measured on 1 Dec 2026 (no memory limit, 32 GB host).
const lab = (o: Partial<Resources> = {}): Resources => ({
  v: 1,
  measured_at: 0,
  memory: { limit_mb: null, used_mb: 134, host_total_mb: 31000, host_available_mb: 20000 },
  services: [
    { name: "mdm-api", running: true, rss_mb: 20 },
    { name: "mdm-device", running: true, rss_mb: 11 },
    { name: "mdm-broker", running: true, rss_mb: 8 },
    { name: "mdm-staging", running: true, rss_mb: 128 },
    { name: "mdm-supervisor", running: true, rss_mb: 10 },
  ],
  disk: { volume: "content", total_gb: 500, free_gb: 200, write_mbps: 400 },
  network: { link_mbps: 1000 },
  ...o,
});

const row = (p: ReturnType<typeof plan>, id: string) => p.rows.find((r) => r.feature.id === id)!;

describe("server sizing", () => {
  it("fits the default features in 2 GB and recommends 4 GB", () => {
    const p = plan(inputs({ targetMb: MINIMUM_TARGET_MB }), defaultsOn(), lab());
    expect(p.fits).toBe(true);
    expect(p.rows.filter((r) => r.on && r.advice === "turn_off")).toEqual([]);
    expect(p.totalMb).toBeLessThan(MINIMUM_TARGET_MB - p.headroomMb);
    // ClamAV doesn't fit at 2 GB, but does at 4 GB.
    expect(row(p, "clamav").advice).toBe("leave_off");
    expect(row(plan(inputs(), defaultsOn(), lab()), "clamav").advice).toBe("can_turn_on");
  });

  it("turns off the least important features when memory is short", () => {
    const on = { ...defaultsOn(), clamav: true, netboot: true };
    const p = plan(inputs({ targetMb: 2048 }), on, lab());
    expect(p.fits).toBe(false);
    expect(row(p, "clamav").advice).toBe("turn_off");
    expect(row(p, "core").advice).toBe("required");
    expect(row(p, "windows_updates").advice).toBe("keep");
  });

  it("a container limit lower than the target wins", () => {
    const r = lab({ memory: { limit_mb: 1024, used_mb: 200, host_total_mb: 31000, host_available_mb: 20000 } });
    expect(effectiveTarget(inputs(), r)).toEqual({ mb: 1024, source: "container" });
    expect(effectiveTarget(inputs({ targetMb: 0 }), lab())).toEqual({ mb: 31000, source: "host" });
    expect(effectiveTarget(inputs({ targetMb: 0 }), null)).toEqual({ mb: 4096, source: "default" });
  });

  it("uses measured memory when it is above the estimate", () => {
    const r = lab();
    r.services[3].rss_mb = 900; // mdm-staging
    const p = plan(inputs(), defaultsOn(), r);
    expect(row(p, "staging").memMb).toBe(900);
    expect(row(p, "staging").measuredMb).toBe(900);
    expect(row(p, "core").measuredMb).toBe(49);
  });

  it("explains slow links, slow disks, full disks and missing dependencies", () => {
    const r = lab({ disk: { volume: "content", total_gb: 40, free_gb: 12, write_mbps: 8 }, network: { link_mbps: 10 } });
    const on = { ...defaultsOn(), staging: false, netboot: true };
    const p = plan(inputs({ internetMbps: 4 }), on, r);
    const codes = (id: string) => row(p, id).issues.map((i) => i.code);
    expect(codes("apt")).toContain("needs_feature");
    expect(codes("apt")).toContain("internet_slow");
    expect(row(p, "apt").advice).toBe("turn_off");
    expect(codes("netboot")).toContain("lan_slow");
    expect(codes("postgres")).toContain("disk_slow");
    expect(codes("windows_updates")).toContain("disk_full");
    expect(row(p, "windows_updates").advice).toBe("turn_off");
    // Unknown internet speed is a hint, not a problem.
    const q = plan(inputs(), defaultsOn(), lab());
    expect(row(q, "staging").issues).toEqual([{ code: "internet_unknown", tone: "info", params: { need: 2 } }]);
  });

  it("flags pass-through downloads once less than 50 GB are free", () => {
    const low = plan(inputs({ internetMbps: 100 }), defaultsOn(), lab({ disk: { volume: "content", total_gb: 100, free_gb: 30, write_mbps: 400 } }));
    expect(row(low, "pass_through").issues).toContainEqual({ code: "disk_low_auto", tone: "info", params: { free: 30, below: 50 } });
    // Planned for now: offered, not pushed.
    expect(row(low, "pass_through").advice).toBe("can_turn_on");
    const roomy = plan(inputs({ internetMbps: 100 }), defaultsOn(), lab());
    expect(row(roomy, "pass_through").issues.map((i) => i.code)).not.toContain("disk_low_auto");
    expect(defaultsOn().pass_through).toBe(false);
  });

  it("admin overrides win over measured speeds", () => {
    const p = plan(inputs({ lanMbps: 50, diskMbps: 5 }), { ...defaultsOn(), netboot: true }, lab());
    expect(p.lanMbps).toBe(50);
    expect(p.diskMbps).toBe(5);
    expect(row(p, "netboot").issues.map((i) => i.code)).toContain("lan_slow");
  });

  it("detects running services and suggests default features that are off", () => {
    const r = lab();
    r.services[3].running = false; // no staging
    const on = detectOn(r);
    expect(on.staging).toBe(false);
    expect(on.core).toBe(true);
    const p = plan(inputs(), on, r);
    expect(row(p, "staging").advice).toBe("turn_on");
  });

  it("grows with the fleet", () => {
    const small = plan(inputs({ devices: 100 }), defaultsOn(), lab());
    const big = plan(inputs({ devices: 20000 }), defaultsOn(), lab());
    expect(big.totalMb).toBeGreaterThan(small.totalMb + 2000);
    expect(big.diskGb).toBeGreaterThan(small.diskGb + 90);
  });

  it("every feature is described", () => {
    for (const f of FEATURES) {
      expect(f.name && f.what && f.how).toBeTruthy();
      if (f.needs) expect(FEATURES.some((g) => g.id === f.needs)).toBe(true);
    }
  });
});
