// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The MyDM window (Status, Settings, Settings sync, About) in WinUI 3, for Windows 10 1809 and
// later: started by the tray as `MyDM.Store.exe --info <tab>`. Its content is the tray's
// `mydm-tray --info-json` (mdm_ui_core::info, already in the person's language), so it shows
// exactly what the native window and the Linux page show; its buttons run
// `mydm-tray --info-action <action>` (Sync now, Apply now) or open a link, and its switches run
// `mydm-tray --info-action choose:<part>:on|off[:here]` (the person's choices of what syncs).
#pragma once
#include "pch.h"
#include "Look.h"
#include <set>

namespace MyDMStore
{
    class InfoWindow
    {
    public:
        explicit InfoWindow(std::wstring tab);
        void Activate() { window.Activate(); }

    private:
        using JsonObject = winrt::Windows::Data::Json::JsonObject;

        winrt::fire_and_forget Load();
        void Draw();
        void ShowTab();
        winrt::Microsoft::UI::Xaml::UIElement Hero(JsonObject const& tab);
        winrt::Microsoft::UI::Xaml::UIElement Row(JsonObject const& row, bool first);
        winrt::Microsoft::UI::Xaml::UIElement AppCell(JsonObject const& row);
        winrt::fire_and_forget Act(std::wstring action, std::wstring link);

        winrt::Microsoft::UI::Xaml::Window window;
        winrt::Microsoft::UI::Xaml::Controls::NavigationView nav{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ScrollViewer scroll;
        winrt::Microsoft::UI::Xaml::Controls::DropDownButton look{ nullptr };
        winrt::Microsoft::UI::Xaml::DispatcherTimer refresh;
        JsonObject info{ nullptr };
        std::wstring current;
        Pictures pictures;
        // The sections of the Settings page the person folded.
        std::set<std::wstring> folded;
        // How the apps are shown, and whether the person chose it in this window.
        AppView view = AppView::Details;
        bool viewed = false;
        bool busy = false;
        Checker checker;
        // **Only on this PC** is ticked: switches apply to this device only.
        bool here = false;
    };
}
