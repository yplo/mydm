// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The MyDM window in WinUI 3 (see InfoWindow.h). The tray is asked on a background thread and
// the answer drawn on the UI thread; the window reloads every 10 seconds and after a button.
#include "pch.h"
#include "InfoWindow.h"

#pragma comment(lib, "shell32.lib")

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Microsoft::UI;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;

namespace MyDMStore
{
    namespace
    {
        std::wstring Str(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key))
                return {};
            auto v = o.GetNamedValue(key);
            return v.ValueType() == JsonValueType::String ? std::wstring(v.GetString()) : std::wstring();
        }

        JsonObject Obj(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key) || o.GetNamedValue(key).ValueType() != JsonValueType::Object)
                return nullptr;
            return o.GetNamedObject(key);
        }

        bool Flag(JsonObject const& o, wchar_t const* key)
        {
            return o && o.HasKey(key) && o.GetNamedValue(key).ValueType() == JsonValueType::Boolean &&
                   o.GetNamedBoolean(key);
        }

        // A part id as the tray writes it: letters, digits and . _ - : only (it goes on a
        // command line).
        bool SafePart(std::wstring const& p)
        {
            if (p.empty() || p.size() > 80)
                return false;
            for (wchar_t c : p)
                if (!(iswalnum(c) || c == L'.' || c == L'_' || c == L'-' || c == L':'))
                    return false;
            return true;
        }

        JsonArray Arr(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key) || o.GetNamedValue(key).ValueType() != JsonValueType::Array)
                return JsonArray();
            return o.GetNamedArray(key);
        }

        TextBlock Words(std::wstring const& text, double size = 14, bool dim = false)
        {
            TextBlock t;
            t.Text(text);
            t.FontSize(size);
            t.TextWrapping(TextWrapping::Wrap);
            if (dim)
                t.Opacity(0.7);
            return t;
        }

        // The status tones of every MyDM app: green meets policy, amber needs attention, blue
        // syncing, grey not managed.
        Brush Tone(std::wstring const& tone)
        {
            Windows::UI::Color c{ 255, 0x70, 0x70, 0x70 };
            if (tone == L"good")
                c = { 255, 0x10, 0x7C, 0x10 };
            else if (tone == L"attention")
                c = { 255, 0xC1, 0x6B, 0x00 };
            else if (tone == L"busy")
                c = { 255, 0x00, 0x67, 0xC0 };
            return SolidColorBrush(c);
        }

        FrameworkElement Dot(std::wstring const& tone)
        {
            Shapes::Ellipse e;
            e.Width(10);
            e.Height(10);
            e.Fill(Tone(tone));
            e.VerticalAlignment(VerticalAlignment::Center);
            return e;
        }

        // The tray prints errors on the same pipe before or after the JSON: take the object.
        JsonObject ParseInfo(std::string const& out)
        {
            auto a = out.find('{');
            auto b = out.rfind('}');
            JsonObject o{ nullptr };
            if (a == std::string::npos || b == std::string::npos || b < a)
                return nullptr;
            if (!JsonObject::TryParse(FromUtf8(out.substr(a, b - a + 1)), o))
                return nullptr;
            return o;
        }
    }

    InfoWindow::InfoWindow(std::wstring tab) : current(std::move(tab))
    {
        window.Title(L"MyDM");
        if (HICON icon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1)))
            window.AppWindow().SetIcon(GetIconIdFromIcon(icon));
        window.AppWindow().Resize({ 760, 620 });
        MarkWindow(window, InfoKind);

        nav.PaneDisplayMode(NavigationViewPaneDisplayMode::Top);
        nav.IsBackButtonVisible(NavigationViewBackButtonVisible::Collapsed);
        nav.IsSettingsVisible(false);
        nav.SelectionChanged([this](auto&&, NavigationViewSelectionChangedEventArgs const& e) {
            if (auto item = e.SelectedItem().try_as<NavigationViewItem>())
            {
                current = unbox_value<hstring>(item.Tag()).c_str();
                ShowTab();
            }
        });
        scroll.Padding(ThicknessHelper::FromLengths(28, 16, 28, 24));
        nav.Content(scroll);
        window.Content(nav);
        scroll.Content(Words(L"…", 14, true));

        refresh.Interval(std::chrono::seconds(10));
        refresh.Tick([this](auto&&, auto&&) { Load(); });
        refresh.Start();
        Load();
    }

    fire_and_forget InfoWindow::Load()
    {
        if (busy)
            co_return;
        busy = true;
        apartment_context ui;
        co_await resume_background();
        auto out = RunTray(L"--info-json");
        co_await ui;
        busy = false;
        auto o = ParseInfo(out);
        if (!o)
        {
            if (!info)
                scroll.Content(Words(L"…", 14, true));
            co_return;
        }
        // Redraw only when something changed, so a reload doesn't move the person's scroll.
        if (info && info.Stringify() == o.Stringify())
            co_return;
        info = o;
        Draw();
    }

    void InfoWindow::Draw()
    {
        auto tabs = Arr(info, L"tabs");
        bool found = false;
        for (auto const& v : tabs)
            if (v.ValueType() == JsonValueType::Object && Str(v.GetObject(), L"id") == current)
                found = true;
        if (!found && tabs.Size() > 0 && tabs.GetAt(0).ValueType() == JsonValueType::Object)
            current = Str(tabs.GetAt(0).GetObject(), L"id");
        // Rebuild the tab strip only when the tabs themselves changed.
        std::wstring ids;
        for (auto const& v : tabs)
            if (v.ValueType() == JsonValueType::Object)
                ids += Str(v.GetObject(), L"id") + L"|" + Str(v.GetObject(), L"title") + L";";
        static std::wstring shown;
        if (ids != shown)
        {
            shown = ids;
            nav.MenuItems().Clear();
            for (auto const& v : tabs)
            {
                if (v.ValueType() != JsonValueType::Object)
                    continue;
                auto t = v.GetObject();
                NavigationViewItem item;
                item.Content(box_value(Str(t, L"title")));
                item.Tag(box_value(hstring(Str(t, L"id"))));
                nav.MenuItems().Append(item);
                if (Str(t, L"id") == current)
                    nav.SelectedItem(item);
            }
        }
        ShowTab();
    }

    void InfoWindow::ShowTab()
    {
        JsonObject tab{ nullptr };
        for (auto const& v : Arr(info, L"tabs"))
            if (v.ValueType() == JsonValueType::Object && Str(v.GetObject(), L"id") == current)
                tab = v.GetObject();
        if (!tab)
            return;
        StackPanel page;
        page.Spacing(14);
        page.MaxWidth(720);
        page.HorizontalAlignment(HorizontalAlignment::Left);

        auto head = Str(tab, L"headline");
        if (!head.empty())
        {
            StackPanel line;
            line.Orientation(Orientation::Horizontal);
            line.Spacing(10);
            if (!Str(tab, L"tone").empty())
                line.Children().Append(Dot(Str(tab, L"tone")));
            auto h = Words(head, 20);
            h.FontWeight(Windows::UI::Text::FontWeight{ 600 });
            line.Children().Append(h);
            page.Children().Append(line);
        }

        // The box that makes the next switch apply only to this PC (settings sync).
        auto scope = Str(tab, L"choice_scope");
        if (!scope.empty())
        {
            CheckBox box;
            box.Content(box_value(scope));
            box.IsChecked(here);
            box.Checked([this](auto&&, auto&&) { here = true; });
            box.Unchecked([this](auto&&, auto&&) { here = false; });
            page.Children().Append(box);
        }

        for (auto const& sv : Arr(tab, L"sections"))
        {
            if (sv.ValueType() != JsonValueType::Object)
                continue;
            auto sec = sv.GetObject();
            auto title = Str(sec, L"title");
            if (!title.empty())
            {
                auto t = Words(title, 14);
                t.FontWeight(Windows::UI::Text::FontWeight{ 600 });
                t.Margin(ThicknessHelper::FromLengths(0, 8, 0, 0));
                page.Children().Append(t);
            }
            Border card;
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
            card.Padding(ThicknessHelper::FromLengths(16, 10, 16, 10));
            card.Background(Application::Current().Resources().Lookup(box_value(L"CardBackgroundFillColorDefaultBrush")).as<Brush>());
            Grid rows;
            rows.ColumnSpacing(16);
            rows.RowSpacing(8);
            ColumnDefinition c0, c1, c2;
            c0.Width(GridLengthHelper::FromValueAndType(2, GridUnitType::Star));
            c1.Width(GridLengthHelper::FromValueAndType(3, GridUnitType::Star));
            c2.Width(GridLengthHelper::Auto());
            rows.ColumnDefinitions().Append(c0);
            rows.ColumnDefinitions().Append(c1);
            rows.ColumnDefinitions().Append(c2);
            int r = 0;
            for (auto const& rv : Arr(sec, L"rows"))
            {
                if (rv.ValueType() != JsonValueType::Object)
                    continue;
                auto row = rv.GetObject();
                RowDefinition rd;
                rd.Height(GridLengthHelper::Auto());
                rows.RowDefinitions().Append(rd);
                auto label = Words(Str(row, L"label"), 14, true);
                Grid::SetRow(label, r);
                rows.Children().Append(label);
                // Dot and text in a grid, so a long value wraps instead of running off.
                Grid value;
                value.ColumnSpacing(8);
                ColumnDefinition d0, d1;
                d0.Width(GridLengthHelper::Auto());
                d1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
                value.ColumnDefinitions().Append(d0);
                value.ColumnDefinitions().Append(d1);
                if (!Str(row, L"tone").empty())
                {
                    auto dot = Dot(Str(row, L"tone"));
                    dot.VerticalAlignment(VerticalAlignment::Top);
                    dot.Margin(ThicknessHelper::FromLengths(0, 6, 0, 0));
                    value.Children().Append(dot);
                }
                auto text = Words(Str(row, L"value"));
                text.IsTextSelectionEnabled(true);
                Grid::SetColumn(text, 1);
                value.Children().Append(text);
                Grid::SetRow(value, r);
                Grid::SetColumn(value, 1);
                rows.Children().Append(value);
                // A part of settings sync the person can switch on or off.
                auto sw = Obj(row, L"switch");
                auto part = Str(sw, L"part");
                if (sw && SafePart(part))
                {
                    ToggleSwitch toggle;
                    toggle.OnContent(box_value(L""));
                    toggle.OffContent(box_value(L""));
                    toggle.MinWidth(0);
                    toggle.IsOn(Flag(sw, L"on"));
                    toggle.VerticalAlignment(VerticalAlignment::Center);
                    toggle.Toggled([this, part, toggle](auto&&, auto&&) {
                        toggle.IsEnabled(false);
                        std::wstring action = L"choose:" + part + (toggle.IsOn() ? L":on" : L":off") +
                                              (here ? L":here" : L"");
                        Act(action, L"");
                    });
                    Grid::SetRow(toggle, r);
                    Grid::SetColumn(toggle, 2);
                    rows.Children().Append(toggle);
                }
                r++;
            }
            card.Child(rows);
            page.Children().Append(card);
        }

        auto buttons = Arr(tab, L"buttons");
        if (buttons.Size() > 0)
        {
            StackPanel bar;
            bar.Orientation(Orientation::Horizontal);
            bar.Spacing(8);
            bar.Margin(ThicknessHelper::FromLengths(0, 6, 0, 0));
            bool first = true;
            for (auto const& bv : buttons)
            {
                if (bv.ValueType() != JsonValueType::Object)
                    continue;
                auto b = bv.GetObject();
                Button btn;
                btn.Content(box_value(Str(b, L"label")));
                if (first)
                    btn.Style(Application::Current().Resources().Lookup(box_value(L"AccentButtonStyle")).as<Style>());
                first = false;
                auto action = Str(b, L"action");
                auto link = Str(b, L"link");
                btn.Click([this, action, link, btn](auto&&, auto&&) {
                    btn.IsEnabled(false);
                    Act(action, link);
                });
                bar.Children().Append(btn);
            }
            page.Children().Append(bar);
        }
        scroll.Content(page);
    }

    fire_and_forget InfoWindow::Act(std::wstring action, std::wstring link)
    {
        if (action == L"open")
        {
            // Only web links (the About tab's project page).
            if (link.rfind(L"https://", 0) == 0)
                ShellExecuteW(nullptr, L"open", link.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            ShowTab();
            co_return;
        }
        bool choose = action.rfind(L"choose:", 0) == 0 && SafePart(action);
        if (action != L"sync_now" && action != L"apply_now" && !choose)
            co_return;
        apartment_context ui;
        co_await resume_background();
        RunTray(L"--info-action " + action);
        co_await ui;
        info = nullptr;
        Load();
    }
}
