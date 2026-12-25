// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The store window: search, state filters with counts, categories, one page of apps at a time,
// and, where the admin allows it, unapproved apps to request. Mirrors the web store
// (ui/mdm-tray/src/store/store.js) so both look and behave the same.
#pragma once
#include "pch.h"
#include "Look.h"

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

        UIElement SearchBox();
        UIElement Build();
        void Reflow();
        std::wstring Where() const;
        void Go(std::wstring const& tag);
        winrt::Microsoft::UI::Xaml::UIElement About();
        void Banner(std::wstring const& text, bool bad);
        void HideBanner();
        void DrawSide(JsonObject const* store);
        void Pager(int64_t total);
        winrt::fire_and_forget Load();
        winrt::Microsoft::UI::Xaml::Controls::Border AppTile(winrt::Microsoft::UI::Xaml::FrameworkElement picture,
                                                             winrt::Microsoft::UI::Xaml::Controls::StackPanel what,
                                                             winrt::Microsoft::UI::Xaml::Controls::StackPanel state,
                                                             winrt::Microsoft::UI::Xaml::Controls::Button action);
        UIElement AppCard(JsonObject const& app);
        UIElement CatalogCard(JsonObject const& item);
        winrt::fire_and_forget Install(std::wstring id, winrt::Microsoft::UI::Xaml::Controls::Button b);
        winrt::fire_and_forget Ask(JsonObject item);

        Text T;
        winrt::Microsoft::UI::Xaml::Window window;
        winrt::Microsoft::UI::Xaml::Controls::AutoSuggestBox search;
        winrt::Microsoft::UI::Xaml::Controls::NavigationView nav{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::InfoBar banner;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock section;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock note;
        winrt::Microsoft::UI::Xaml::Controls::Grid list;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock empty;
        winrt::Microsoft::UI::Xaml::Controls::Button prev, next;
        winrt::Microsoft::UI::Xaml::Controls::TextBlock range;
        winrt::Microsoft::UI::Xaml::Controls::StackPanel pager;
        winrt::Microsoft::UI::Xaml::Controls::ScrollViewer scroll;
        winrt::Microsoft::UI::Xaml::DispatcherTimer poll;
        winrt::Microsoft::UI::Xaml::DispatcherTimer typing;
        Pictures pictures;
        // The navigation as last drawn, and whether it is being drawn (its selection is ours then).
        std::wstring side;
        bool drawing = false;

        std::wstring query;
        std::wstring category;
        std::wstring filter = L"all";
        int64_t offset = 0;
        bool showUnapproved = false;
        int loadId = 0;
    };
}
