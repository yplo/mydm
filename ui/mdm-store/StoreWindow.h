// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The store window: search, state filters with counts, categories, one page of apps at a time,
// what was installed, updated and removed in the last year, and, where the admin allows it,
// unapproved apps to request. Mirrors the web store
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
        std::wstring Where() const;
        void Go(std::wstring const& tag);
        winrt::Microsoft::UI::Xaml::UIElement About();
        void Banner(std::wstring const& text, bool bad);
        void HideBanner();
        void DrawSide(JsonObject const* store);
        void Pager(int64_t total);
        winrt::fire_and_forget Load();
        // What a card says, whichever view draws it.
        struct Entry
        {
            std::wstring picture, name, meta, about;
            // How the app stands, with what follows from it (progress, a note), and in one line.
            winrt::Microsoft::UI::Xaml::Controls::StackPanel state;
            std::wstring line;
            winrt::Microsoft::UI::Xaml::Controls::Button action{ nullptr };
        };
        UIElement Draw(Entry const& e);
        UIElement IconCard(Entry const& e);
        UIElement TileCard(Entry const& e);
        UIElement RowCard(Entry const& e, bool details);
        UIElement AppCard(JsonObject const& app);
        UIElement CatalogCard(JsonObject const& item);
        winrt::fire_and_forget LoadHistory(int id);
        std::wstring UpdateKind(std::wstring const& kind);
        UIElement HistoryRow(JsonObject const& entry, std::wstring const& time);
        double Narrowest() const { return showHistory ? 0 : CardWidth(view); }
        winrt::fire_and_forget Install(std::wstring id, winrt::Microsoft::UI::Xaml::Controls::Button b);
        winrt::fire_and_forget Restart(winrt::Microsoft::UI::Xaml::Controls::Button b);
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
        winrt::Microsoft::UI::Xaml::Controls::DropDownButton viewButton{ nullptr };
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
        bool showHistory = false;
        AppView view = AppView::Tiles;
        int loadId = 0;
    };
}
