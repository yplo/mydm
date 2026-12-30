// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Client of the agent's local pipe (agent_local@1, mdm_core::local), the store's words and the
// tray (mydm-tray --store-strings, --info-json, --info-action).
#pragma once
#include "pch.h"

namespace MyDMStore
{
    struct AgentError
    {
        std::wstring code;
        std::wstring message;
    };

    // One request (`v` is added) on a new connection; the agent's answer, or AgentError (also
    // when the agent refused: its `error`). Blocking: call it off the UI thread.
    winrt::Windows::Data::Json::JsonObject Call(winrt::Windows::Data::Json::JsonObject req);

    // The store's words in the user's language from `mdm-tray --store-strings` next to this
    // folder; English (the key) when the tray isn't there.
    class Text
    {
    public:
        void Load();
        std::wstring operator[](std::wstring const& english) const;
        std::wstring F(std::wstring const& english,
                       std::initializer_list<std::pair<std::wstring, std::wstring>> vars) const;

    private:
        std::map<std::wstring, std::wstring> words;
    };

    // Runs mydm-tray (next to this folder) with `args` and returns what it printed; empty when the
    // tray isn't there. Blocking: call it off the UI thread.
    std::string RunTray(std::wstring const& args);
    // The same for one that goes on for a while: `line` gets each line as soon as it is printed.
    void FollowTray(std::wstring const& args, std::function<void(std::string const&)> const& line);
    std::wstring FromUtf8(std::string const& s);

    std::vector<uint8_t> Base64(std::wstring const& s);
    void Log(std::wstring const& line);

    // Window kinds, kept as a property on each top-level window so a second start brings the
    // right one forward.
    constexpr int StoreKind = 1;
    constexpr int InfoKind = 2;
    void MarkWindow(winrt::Microsoft::UI::Xaml::Window const& w, int kind);
    void ActivateExisting(int kind);
}
