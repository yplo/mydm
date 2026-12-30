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

        // The caption a section is remembered by when the person folds it: without its count, which
        // changes while apps are installed.
        std::wstring Fold(std::wstring title)
        {
            auto at = title.rfind(L" (");
            return at == std::wstring::npos ? title : title.substr(0, at);
        }

        bool HasApps(JsonObject const& tab)
        {
            for (auto const& s : Arr(tab, L"sections"))
                if (s.ValueType() == JsonValueType::Object)
                    for (auto const& r : Arr(s.GetObject(), L"rows"))
                        if (r.ValueType() == JsonValueType::Object && !Str(r.GetObject(), L"picture").empty())
                            return true;
            return false;
        }

        FrameworkElement RowIcon(std::wstring const& name)
        {
            auto i = Icon(name);
            if (!i)
                return nullptr;
            i.Style(Look(L"MyIcon-off"));
            i.VerticalAlignment(VerticalAlignment::Center);
            return i;
        }

        ColumnDefinition Column(double share)
        {
            ColumnDefinition c;
            c.Width(share > 0 ? GridLengthHelper::FromValueAndType(share, GridUnitType::Star) : GridLengthHelper::Auto());
            return c;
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
        auto frame = MakeFrame(window, L"MyDM", InfoKind, 920, 700, 720);
        nav = frame.nav;
        nav.SelectionChanged([this](auto&&, NavigationViewSelectionChangedEventArgs const& e) {
            if (auto item = e.SelectedItem().try_as<NavigationViewItem>())
            {
                current = unbox_value<hstring>(item.Tag()).c_str();
                ShowTab();
                scroll.ChangeView(nullptr, 0.0, nullptr, true);
            }
        });
        nav.Content(scroll);
        scroll.Content(Words(L"…", L"MyBodyDim"));

        checker.over = [this](std::wstring const&, bool) { Load(); };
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
                scroll.Content(Words(L"…", L"MyBodyDim"));
            co_return;
        }
        // Redraw only when something changed, so a reload doesn't move the person's scroll.
        if (info && info.Stringify() == o.Stringify())
            co_return;
        // Nor under an open View menu, which would close: the next reload draws it.
        if (look && look.Flyout().IsOpen())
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
            nav.FooterMenuItems().Clear();
            for (auto const& v : tabs)
            {
                if (v.ValueType() != JsonValueType::Object)
                    continue;
                auto t = v.GetObject();
                NavigationViewItem item;
                item.Content(box_value(Str(t, L"title")));
                item.Tag(box_value(hstring(Str(t, L"id"))));
                if (auto icon = Icon(Str(t, L"icon")))
                    item.Icon(icon);
                // About goes to the foot of the navigation, where Windows' apps have it.
                (Str(t, L"id") == L"about" ? nav.FooterMenuItems() : nav.MenuItems()).Append(item);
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
        page.Spacing(4);
        // On the page, not the viewer: rows then scroll all the way to the window's edge.
        page.Margin(ThicknessHelper::FromLengths(36, 24, 36, 36));
        page.MaxWidth(1000);

        auto title = Words(Str(tab, L"title"), L"MyTitle");
        Automation::AutomationProperties::SetHeadingLevel(title, Automation::Peers::AutomationHeadingLevel::Level1);
        Grid head;
        head.Margin(ThicknessHelper::FromLengths(0, 0, 0, 16));
        head.ColumnDefinitions().Append(Column(1));
        head.ColumnDefinitions().Append(Column(0));
        head.Children().Append(title);
        bool folds = current == L"settings";
        auto views = Obj(info, L"views");
        if (!viewed)
            view = ViewOf(Str(views, L"current"), AppView::Details);
        if (folds && views && HasApps(tab))
        {
            std::vector<ViewOption> options;
            for (auto const& v : Arr(views, L"options"))
                if (v.ValueType() == JsonValueType::Object)
                    options.push_back({ ViewOf(Str(v.GetObject(), L"id"), AppView::Details), Str(v.GetObject(), L"label") });
            look = ViewButton(Str(views, L"label"), options, view, L"apps", [this](AppView v) {
                view = v;
                viewed = true;
                ShowTab();
            });
            Grid::SetColumn(look, 1);
            head.Children().Append(look);
        }
        page.Children().Append(head);
        page.Children().Append(Hero(tab));

        // The box that makes the next switch apply only to this PC (settings sync).
        auto scope = Str(tab, L"choice_scope");
        if (!scope.empty())
        {
            CheckBox box;
            box.Content(box_value(scope));
            box.IsChecked(here);
            box.Margin(ThicknessHelper::FromLengths(0, 8, 0, 0));
            box.Checked([this](auto&&, auto&&) { here = true; });
            box.Unchecked([this](auto&&, auto&&) { here = false; });
            page.Children().Append(box);
        }

        for (auto const& sv : Arr(tab, L"sections"))
        {
            if (sv.ValueType() != JsonValueType::Object)
                continue;
            auto sec = sv.GetObject();
            StackPanel rows;
            // Apps in the view the person chose; what else is in the section stays a row.
            Grid apps;
            apps.ColumnSpacing(8);
            apps.RowSpacing(8);
            apps.Padding(ThicknessHelper::FromUniformLength(12));
            bool first = true;
            for (auto const& rv : Arr(sec, L"rows"))
            {
                if (rv.ValueType() != JsonValueType::Object)
                    continue;
                if (view != AppView::Details && !Str(rv.GetObject(), L"picture").empty())
                {
                    apps.Children().Append(AppCell(rv.GetObject()));
                    continue;
                }
                rows.Children().Append(Row(rv.GetObject(), first && !folds));
                first = false;
            }
            if (apps.Children().Size() > 0)
            {
                double width = view == AppView::Icons ? 130 : view == AppView::List ? 210 : 270;
                apps.SizeChanged([width](winrt::Windows::Foundation::IInspectable const& s, SizeChangedEventArgs const& e) {
                    if (e.NewSize().Width != e.PreviousSize().Width)
                        Reflow(s.as<Grid>(), width);
                });
                rows.Children().InsertAt(0, apps);
            }
            auto name = Str(sec, L"title");
            if (folds && !name.empty())
            {
                // Long lists fold away; what the person folded stays so while the window is open.
                Expander e;
                e.Header(Words(name, L"MyStrong"));
                Automation::AutomationProperties::SetName(e, name);
                e.HorizontalAlignment(HorizontalAlignment::Stretch);
                e.HorizontalContentAlignment(HorizontalAlignment::Stretch);
                e.Padding(ThicknessHelper::FromUniformLength(0));
                e.Content(rows);
                auto key = Fold(name);
                e.IsExpanded(!folded.contains(key));
                e.Expanding([this, key](auto&&, auto&&) { folded.erase(key); });
                e.Collapsed([this, key](auto&&, auto&&) { folded.insert(key); });
                page.Children().Append(e);
                continue;
            }
            if (!name.empty())
            {
                auto t = Words(name, L"MyStrong");
                t.Margin(ThicknessHelper::FromLengths(1, 20, 0, 4));
                Automation::AutomationProperties::SetHeadingLevel(t, Automation::Peers::AutomationHeadingLevel::Level2);
                page.Children().Append(t);
            }
            page.Children().Append(Card(rows, 0));
        }
        // In a grid that fills the viewer: a viewer places content with a largest width by the width it
        // asks for, so in a wide window the page stood off centre and moved with every view.
        Grid middle;
        middle.Children().Append(page);
        scroll.Content(middle);
    }

    // The card at the top of a page: how things stand, and what the person can do about it.
    UIElement InfoWindow::Hero(JsonObject const& tab)
    {
        StackPanel bar;
        bar.Orientation(Orientation::Horizontal);
        bar.Spacing(8);
        bar.VerticalAlignment(VerticalAlignment::Center);
        bool checks = false;
        for (auto const& bv : Arr(tab, L"buttons"))
        {
            if (bv.ValueType() != JsonValueType::Object)
                continue;
            auto b = bv.GetObject();
            if (Str(b, L"action") == L"sync_now")
            {
                bar.Children().Append(checker.Button(Str(b, L"label"), bar.Children().Size() == 0));
                checks = true;
                continue;
            }
            Button btn;
            btn.Content(box_value(Str(b, L"label")));
            if (bar.Children().Size() == 0)
                btn.Style(Look(L"AccentButtonStyle"));
            auto action = Str(b, L"action");
            auto link = Str(b, L"link");
            btn.Click([this, action, link, btn](auto&&, auto&&) {
                btn.IsEnabled(false);
                Act(action, link);
            });
            bar.Children().Append(btn);
        }
        auto head = Str(tab, L"headline");
        if (head.empty())
            return bar;
        auto tone = Str(tab, L"tone");
        Grid g;
        g.ColumnSpacing(16);
        g.RowSpacing(16);
        g.ColumnDefinitions().Append(Column(0));
        g.ColumnDefinitions().Append(Column(1));
        auto icon = Icon(tone == L"attention" ? L"warning" : tone == L"busy" ? L"sync" : tone == L"good" ? L"status" : L"info", 32);
        icon.Style(Look(Toned(L"MyIcon", tone)));
        g.Children().Append(icon);
        auto h = Words(head, L"MySubtitle");
        h.VerticalAlignment(VerticalAlignment::Center);
        Grid::SetColumn(h, 1);
        g.Children().Append(h);
        if (bar.Children().Size() > 0)
        {
            // Under the headline: German and Malay buttons don't fit beside a long one.
            for (int i = 0; i < 3; i++)
            {
                RowDefinition r;
                r.Height(GridLengthHelper::Auto());
                g.RowDefinitions().Append(r);
            }
            Grid::SetRow(bar, 1);
            Grid::SetColumn(bar, 1);
            g.Children().Append(bar);
        }
        // How the check goes, below its button.
        if (checks)
        {
            auto line = checker.Line();
            Grid::SetRow(line, 2);
            Grid::SetColumn(line, 1);
            g.Children().Append(line);
        }
        return Card(g, 20);
    }

    // An app in one of the closer views: Large icons (picture over the name), Tiles (its state
    // beside the picture) or List (one line, the state in the tip).
    UIElement InfoWindow::AppCell(JsonObject const& row)
    {
        auto label = Str(row, L"label"), value = Str(row, L"value"), tone = Str(row, L"tone"), picture = Str(row, L"picture");
        auto name = Words(label, view == AppView::List ? L"MyBody" : L"MyStrong");
        name.TextTrimming(TextTrimming::CharacterEllipsis);
        name.VerticalAlignment(VerticalAlignment::Center);
        auto state = Words(value, Toned(L"MyState", tone));
        state.TextTrimming(TextTrimming::CharacterEllipsis);
        state.MaxLines(2);
        Grid g;
        g.Padding(ThicknessHelper::FromUniformLength(8));
        // Without a colour of its own the tip would only show over the text.
        g.Background(SolidColorBrush(Colors::Transparent()));
        ToolTipService::SetToolTip(g, box_value(label + L"\n" + value));
        if (view == AppView::Icons)
        {
            StackPanel all;
            all.Spacing(6);
            auto image = pictures.Get(picture, label, 48);
            image.HorizontalAlignment(HorizontalAlignment::Center);
            all.Children().Append(image);
            name.TextAlignment(TextAlignment::Center);
            name.MaxLines(2);
            all.Children().Append(name);
            state.TextAlignment(TextAlignment::Center);
            all.Children().Append(state);
            g.Children().Append(all);
            return g;
        }
        name.TextWrapping(TextWrapping::NoWrap);
        g.ColumnSpacing(12);
        g.ColumnDefinitions().Append(Column(0));
        g.ColumnDefinitions().Append(Column(1));
        g.Children().Append(pictures.Get(picture, label, view == AppView::List ? 24 : 40));
        StackPanel text;
        text.VerticalAlignment(VerticalAlignment::Center);
        text.Children().Append(name);
        // One line in a list.
        if (view == AppView::List)
            state.TextWrapping(TextWrapping::NoWrap);
        text.Children().Append(state);
        Grid::SetColumn(text, 1);
        g.Children().Append(text);
        return g;
    }

    // One line of a card: an app as the App Store shows it (picture, name, state under it), else
    // the name and its value side by side.
    UIElement InfoWindow::Row(JsonObject const& row, bool first)
    {
        Grid g;
        g.ColumnSpacing(16);
        g.MinHeight(48);
        auto label = Str(row, L"label"), value = Str(row, L"value"), tone = Str(row, L"tone"), picture = Str(row, L"picture");
        if (!picture.empty())
        {
            g.Padding(ThicknessHelper::FromLengths(16, 12, 16, 12));
            g.ColumnDefinitions().Append(Column(0));
            g.ColumnDefinitions().Append(Column(1));
            g.Children().Append(pictures.Get(picture, label, 40));
            StackPanel text;
            text.VerticalAlignment(VerticalAlignment::Center);
            text.Children().Append(Words(label, L"MyStrong"));
            text.Children().Append(Words(value, Toned(L"MyState", tone)));
            Grid::SetColumn(text, 1);
            g.Children().Append(text);
        }
        else
        {
            g.Padding(ThicknessHelper::FromLengths(16, 8, 16, 8));
            g.ColumnDefinitions().Append(Column(0));
            g.ColumnDefinitions().Append(Column(2));
            g.ColumnDefinitions().Append(Column(3));
            g.ColumnDefinitions().Append(Column(0));
            if (auto icon = RowIcon(Str(row, L"icon")))
                g.Children().Append(icon);
            auto name = Words(label);
            name.VerticalAlignment(VerticalAlignment::Center);
            Grid::SetColumn(name, 1);
            g.Children().Append(name);
            // Dot and text in a grid, so a long value wraps instead of running off.
            Grid v;
            v.VerticalAlignment(VerticalAlignment::Center);
            v.ColumnSpacing(8);
            v.ColumnDefinitions().Append(Column(0));
            v.ColumnDefinitions().Append(Column(1));
            if (!tone.empty())
            {
                FontIcon dot;
                dot.Glyph(L"\u25CF");
                dot.FontFamily(FontFamily(L"Segoe UI"));
                dot.FontSize(12);
                dot.Style(Look(Toned(L"MyIcon", tone)));
                v.Children().Append(dot);
            }
            auto text = Words(value, L"MyBodyDim");
            text.IsTextSelectionEnabled(true);
            Grid::SetColumn(text, 1);
            v.Children().Append(text);
            Grid::SetColumn(v, 2);
            g.Children().Append(v);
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
                Automation::AutomationProperties::SetName(toggle, label);
                toggle.Toggled([this, part, toggle](auto&&, auto&&) {
                    toggle.IsEnabled(false);
                    std::wstring action = L"choose:" + part + (toggle.IsOn() ? L":on" : L":off") + (here ? L":here" : L"");
                    Act(action, L"");
                });
                Grid::SetColumn(toggle, 3);
                g.Children().Append(toggle);
            }
        }
        if (first)
            return g;
        Border line;
        line.Style(Look(L"MyDivider"));
        line.Child(g);
        return line;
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
        if (action == L"open_store")
        {
            // The store is this program without `--info`; a second start brings an open one forward.
            wchar_t exe[MAX_PATH];
            DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
            if (n > 0 && n < MAX_PATH)
                ShellExecuteW(nullptr, L"open", exe, nullptr, nullptr, SW_SHOWNORMAL);
            ShowTab();
            co_return;
        }
        bool choose = action.rfind(L"choose:", 0) == 0 && SafePart(action);
        if (action != L"apply_now" && !choose)
            co_return;
        apartment_context ui;
        co_await resume_background();
        RunTray(L"--info-action " + action);
        co_await ui;
        info = nullptr;
        Load();
    }
}
