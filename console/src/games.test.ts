// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { blockChoices, type GameRow } from "./games";
import { gameSize, launcherLabel } from "./readable";

const game = (over: Partial<GameRow>): GameRow => ({ platform: "windows", launcher: "steam", id: "70", name: "Half-Life", devices: 2, paths: [], ...over });
const steam = { platform: "windows", id: "steam", app_key: "Steam", devices: 2, unreadable: 0 };

describe("blocking a game", () => {
  it("offers a rule per folder, then the launcher", () => {
    const c = blockChoices(game({ paths: ["C:\\Steam\\Half-Life", "D:\\Games\\Half-Life\\"] }), [steam]);
    expect(c.map((x) => x.key)).toEqual(["C:\\Steam\\Half-Life\\", "D:\\Games\\Half-Life\\", "launcher"]);
    expect(c[0].entry).toEqual({ match: { kind: "path", path: "C:\\Steam\\Half-Life\\" }, name: "Half-Life", source: "inventory" });
    expect(c[2].entry).toMatchObject({ app_key: "Steam" });
  });

  it("never makes a rule for a home folder, and takes only the launcher of the same platform", () => {
    const g = game({ platform: "linux", paths: ["~/.local/share/Steam/steamapps/common/Half-Life", "/srv/games/Half-Life"] });
    expect(blockChoices(g, [steam]).map((x) => x.key)).toEqual(["/srv/games/Half-Life/"]);
    expect(blockChoices(game({ platform: "linux", paths: ["~/x"] }), [steam])).toEqual([]);
  });

  it("blocks an Android game by its package", () => {
    const c = blockChoices(game({ platform: "android", launcher: "android", app_key: "org.example.chess", name: "Chess" }), []);
    expect(c.map((x) => x.entry)).toEqual([{ app_key: "org.example.chess", name: "Chess", source: "inventory" }]);
  });
});

it("shows sizes and launchers it doesn't know", () => {
  expect(gameSize(5 * 1024 ** 3)).toBe("5 GB");
  expect(gameSize(1000)).toBe("1 MB");
  expect(gameSize(undefined)).toBe("—");
  expect(launcherLabel("newstore")).toBe("newstore");
});
