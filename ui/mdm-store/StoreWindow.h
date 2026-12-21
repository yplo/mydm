// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The store window: search, state filters with counts, categories, one page of apps at a time,
// and, where the admin allows it, unapproved apps to request. Mirrors the web store
// (ui/mdm-tray/src/store/store.js) so both look and behave the same.
#pragma once
#include "pch.h"
#include "Agent.h"

namespace MyDMStore
{
    class StoreWindow
    {
    public:
        StoreWindow();
        void Activate() { window.Activate(); }

    private:
        using JsonObject = winrt::Windows::Data::Json::JsonObject;
        using UIElement = winrt::Microsoft::UI::Xaml::UIElement;

        winrt::Microsoft::UI::Xaml::UIElement Build();
        winrt::Microsoft::UI::Xaml::UIElement About();
        void Banner(std::wstring const& text, bool bad);
        void HideBanner();
        winrt::Microsoft::UI::Xaml::Controls::Button NavButton(std::wstring const& label, std::optional<int64_t> count,
                                                               bool current, std::function<void()> click);
        void DrawSide(JsonObject const* store);
        void Pager(int64_t total);
        winrt::fire_and_forget Load();
        winrt::Microsoft::UI::Xaml::Controls::Border Card(winrt::Microsoft::UI::Xaml::FrameworkElement icon,
                                                          winrt::Microsoft::UI::Xaml::FrameworkElement info,
                                                          winrt::Microsoft::UI::Xaml::FrameworkElement action);
        winrt::Microsoft::UI::Xaml::FrameworkElement Letter(std::wstring const& name);
        winrt::Microsoft::UI::Xaml::FrameworkElement Icon(JsonObject const& app);
        winrt::Microsoft::UI::Xaml::FrameworkElement Icon(std::wstring const& id, std::wstring const& name);
        winrt::fire_and_forget FillIcon(winrt::Microsoft::UI::Xaml::Controls::Grid host, std::wstring id);
        UIElement AppCard(JsonObject const& app);
        UIElement CatalogCard(JsonObject const& item);
        winrt::fire_and_forget Install(std::wstring id, winrt::Microsoft::UI::Xaml::Controls::Button b);
        winrt::fire_and_forget Ask(JsonObject item);

        Text T;
        winrt::Microsoft::UI::Xaml::Window window;
        winrt::Microsoft::UI::Xaml::Controls::TextBox search;
        winrt::Microsoft::UI::Xaml::Controls::StackPanel filters;
        winrt::Microsoft::UI::Xaml::Controls::StackPanel cats;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock catHead;
        winrt::Microsoft::UI::Xaml::Controls::ToggleSwitch unapproved;
        winrt::Microsoft::UI::Xaml::Controls::InfoBar banner;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock section;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock note;
        winrt::Microsoft::UI::Xaml::Controls::StackPanel list;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock empty;
        winrt::Microsoft::UI::Xaml::Controls::Button prev, next;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock range;
        winrt::Microsoft::UI::Xaml::Controls::StackPanel pager;
        winrt::Microsoft::UI::Xaml::Controls::ScrollViewer scroll;
        winrt::Microsoft::UI::Xaml::DispatcherTimer poll;
        winrt::Microsoft::UI::Xaml::DispatcherTimer typing;
        std::map<std::wstring, winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage> icons;

        std::wstring query;
        std::wstring category;
        std::wstring filter = L"all";
        int64_t offset = 0;
        bool showUnapproved = false;
        int loadId = 0;
    };
}
