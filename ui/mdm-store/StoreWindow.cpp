// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The store window (see StoreWindow.h). Agent calls run on a background thread and come back to
// the UI thread through the apartment context; a newer load makes an older one's answer moot.
#include "pch.h"
#include "StoreWindow.h"

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Microsoft::UI;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
using namespace Microsoft::UI::Xaml::Media::Imaging;

namespace MyDMStore
{
    namespace
    {
        constexpr int64_t PageSize = 48;
        // The narrowest a card gets before one less fits beside another.
        constexpr double CardWidth = 340;

        std::wstring Join(std::vector<std::wstring> const& parts)
        {
            std::wstring out;
            for (auto const& p : parts)
            {
                if (p.empty())
                    continue;
                if (!out.empty())
                    out += L" · ";
                out += p;
            }
            return out;
        }
    }

    StoreWindow::StoreWindow()
    {
        T.Load();
        auto frame = MakeFrame(window, T[L"App Store"] + L" · MyDM", StoreKind, 1180, 800, 900);
        nav = frame.nav;
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        bool windowed = false;
        for (int i = 1; i < argc; i++)
        {
            std::wstring a = argv[i];
            if (a == L"--windowed")
                windowed = true;
            else if (a == L"--unapproved")
                showUnapproved = true;
            else if (a == L"--query" && i + 1 < argc)
                query = argv[++i];
            else if (a == L"--filter" && i + 1 < argc)
                filter = argv[++i];
        }
        LocalFree(argv);
        if (!windowed)
            if (auto p = window.AppWindow().Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>())
                p.Maximize();
        frame.bar.Content(SearchBox());
        nav.Content(Build());
        DrawSide(nullptr);
        nav.SelectionChanged([this](auto&&, NavigationViewSelectionChangedEventArgs const& e) {
            auto item = e.SelectedItem().try_as<NavigationViewItem>();
            if (item && !drawing)
                Go(unbox_value<hstring>(item.Tag()).c_str());
        });
        poll.Interval(std::chrono::seconds(2));
        poll.Tick([this](auto&&, auto&&) {
            poll.Stop();
            Load();
        });
        Load();
    }

    UIElement StoreWindow::SearchBox()
    {
        search.PlaceholderText(T[L"Search apps"]);
        search.Text(query);
        search.Width(420);
        search.VerticalAlignment(VerticalAlignment::Center);
        SymbolIcon glass;
        glass.Symbol(Symbol::Find);
        search.QueryIcon(glass);
        Automation::AutomationProperties::SetName(search, T[L"Search apps"]);
        typing.Interval(std::chrono::milliseconds(250));
        typing.Tick([this](auto&&, auto&&) {
            typing.Stop();
            std::wstring q(search.Text());
            if (q == query)
                return;
            query = q;
            offset = 0;
            Load();
        });
        search.TextChanged([this](auto&&, auto&&) {
            typing.Stop();
            // Unapproved apps are searched on the server: a letter or two may be a slip, so it
            // waits longer (as store.js).
            std::wstring q(search.Text());
            while (!q.empty() && q.back() == L' ') q.pop_back();
            while (!q.empty() && q.front() == L' ') q.erase(0, 1);
            bool shortQuery = showUnapproved && (q.size() == 1 || q.size() == 2);
            for (wchar_t c : q) shortQuery = shortQuery && c >= 0x20 && c <= 0x7e;
            typing.Interval(std::chrono::milliseconds(shortQuery ? 1000 : 250));
            typing.Start();
        });
        return search;
    }

    UIElement StoreWindow::Build()
    {
        StackPanel main;
        main.Padding(ThicknessHelper::FromLengths(36, 24, 36, 36));
        main.Spacing(12);
        Grid head;
        ColumnDefinition c0, c1;
        c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c1.Width(GridLengthHelper::Auto());
        head.ColumnDefinitions().Append(c0);
        head.ColumnDefinitions().Append(c1);
        section.Style(Look(L"MyTitle"));
        Automation::AutomationProperties::SetHeadingLevel(section, Automation::Peers::AutomationHeadingLevel::Level1);
        head.Children().Append(section);
        Button refresh;
        StackPanel words;
        words.Orientation(Orientation::Horizontal);
        words.Spacing(8);
        words.Children().Append(Icon(L"refresh"));
        words.Children().Append(Words(T[L"Refresh"]));
        refresh.Content(words);
        Automation::AutomationProperties::SetName(refresh, T[L"Refresh"]);
        refresh.VerticalAlignment(VerticalAlignment::Center);
        refresh.Click([this](auto&&, auto&&) {
            HideBanner();
            Load();
        });
        Grid::SetColumn(refresh, 1);
        head.Children().Append(refresh);
        main.Children().Append(head);
        note.Style(Look(L"MyBodyDim"));
        note.TextWrapping(TextWrapping::Wrap);
        note.Visibility(Visibility::Collapsed);
        main.Children().Append(note);
        banner.IsClosable(true);
        banner.IsOpen(false);
        main.Children().Append(banner);
        list.ColumnSpacing(12);
        list.RowSpacing(12);
        list.SizeChanged([this](auto&&, SizeChangedEventArgs const& e) {
            if (e.NewSize().Width != e.PreviousSize().Width)
                Reflow();
        });
        main.Children().Append(list);
        empty.Style(Look(L"MyBodyDim"));
        empty.HorizontalAlignment(HorizontalAlignment::Center);
        empty.Margin(ThicknessHelper::FromLengths(0, 60, 0, 0));
        empty.Visibility(Visibility::Collapsed);
        main.Children().Append(empty);
        prev.Content(box_value(T[L"Previous"]));
        next.Content(box_value(T[L"Next"]));
        prev.Click([this](auto&&, auto&&) {
            offset = (std::max)(int64_t(0), offset - PageSize);
            Load();
            scroll.ChangeView(nullptr, 0.0, nullptr);
        });
        next.Click([this](auto&&, auto&&) {
            offset += PageSize;
            Load();
            scroll.ChangeView(nullptr, 0.0, nullptr);
        });
        range.Style(Look(L"MyBodyDim"));
        range.VerticalAlignment(VerticalAlignment::Center);
        pager.Orientation(Orientation::Horizontal);
        pager.Spacing(16);
        pager.HorizontalAlignment(HorizontalAlignment::Center);
        pager.Margin(ThicknessHelper::FromLengths(0, 20, 0, 0));
        pager.Children().Append(prev);
        pager.Children().Append(range);
        pager.Children().Append(next);
        pager.Visibility(Visibility::Collapsed);
        main.Children().Append(pager);
        main.Children().Append(About());
        scroll.Content(main);
        return scroll;
    }

    // As many cards beside each other as fit, all of a row equally high.
    void StoreWindow::Reflow()
    {
        double width = list.ActualWidth();
        int columns = (std::max)(1, static_cast<int>((width + 12) / (CardWidth + 12)));
        auto cards = list.Children();
        int rows = (static_cast<int>(cards.Size()) + columns - 1) / columns;
        while (static_cast<int>(list.ColumnDefinitions().Size()) != columns)
        {
            if (static_cast<int>(list.ColumnDefinitions().Size()) > columns)
                list.ColumnDefinitions().RemoveAtEnd();
            else
                list.ColumnDefinitions().Append(ColumnDefinition());
        }
        list.RowDefinitions().Clear();
        for (int i = 0; i < rows; i++)
        {
            RowDefinition r;
            r.Height(GridLengthHelper::Auto());
            list.RowDefinitions().Append(r);
        }
        for (uint32_t i = 0; i < cards.Size(); i++)
        {
            auto card = cards.GetAt(i).as<FrameworkElement>();
            Grid::SetRow(card, static_cast<int>(i) / columns);
            Grid::SetColumn(card, static_cast<int>(i) % columns);
        }
    }

    // About MyDM: version, copyright, licence and the project's home, from the tray
    // (mdm_ui_core::about). NOTICE's section 7(b) terms ask legal notices to name MyDM with its
    // link. An older tray without the about.* facts gets the defaults.
    UIElement StoreWindow::About()
    {
        auto fact = [this](std::wstring const& key, std::wstring const& fallback) {
            auto v = T[key];
            return v == key || v.empty() ? fallback : v;
        };
        std::wstring url = fact(L"about.url", L"https://github.com/yplo/mydm");
        if (url.rfind(L"https://", 0) != 0)
            url = L"https://github.com/yplo/mydm";
        StackPanel about;
        about.Spacing(2);
        about.Margin(ThicknessHelper::FromLengths(0, 32, 0, 0));
        about.Children().Append(Words(T[L"About MyDM"], L"MyStrong"));
        auto version = fact(L"about.version", L"");
        about.Children().Append(Words(Join({ version.empty() ? L"" : T.F(L"Version {version}", { { L"version", version } }),
                                             fact(L"about.copyright", L"\u00A9 MyDM contributors"),
                                             T.F(L"License: {license}", { { L"license", fact(L"about.license", L"LGPL-3.0-only") } }) }),
                                       L"MyCaption"));
        HyperlinkButton link;
        link.Content(box_value(T[L"Source code and license on GitHub"]));
        link.NavigateUri(Windows::Foundation::Uri(url));
        link.Padding(ThicknessHelper::FromLengths(0, 2, 0, 2));
        link.FontSize(12);
        about.Children().Append(link);
        return about;
    }

    void StoreWindow::Banner(std::wstring const& text, bool bad)
    {
        banner.Message(text);
        banner.Severity(bad ? InfoBarSeverity::Error : InfoBarSeverity::Informational);
        banner.IsOpen(true);
    }

    void StoreWindow::HideBanner()
    {
        banner.IsOpen(false);
    }

    // What the navigation shows: the filters, the categories the agent has apps in, and the
    // unapproved apps where the policy allows them. Rebuilt only when something in it changed, so
    // it doesn't flicker while an app installs.
    void StoreWindow::DrawSide(JsonObject const* store)
    {
        struct Entry
        {
            std::wstring tag, label, icon;
            std::optional<int64_t> count;
        };
        JsonObject counts = store ? Obj(*store, L"counts") : nullptr;
        auto n = [&](wchar_t const* key) { return counts ? std::optional<int64_t>(Num(counts, key)) : std::nullopt; };
        std::vector<Entry> all{
            { L"filter:all", T[L"All"], L"app", n(L"all") },
            { L"filter:installed", T[L"Installed"], L"done", n(L"installed") },
            { L"filter:available", T[L"Available"], L"update", n(L"available") },
            { L"filter:updates", T[L"Updates"], L"sync", n(L"updates") },
        };
        size_t cats = all.size();
        for (auto const& v : store ? Arr(*store, L"categories") : JsonArray())
            if (v.ValueType() == JsonValueType::Object)
            {
                auto c = v.GetObject();
                auto name = Str(c, L"name");
                all.push_back({ L"category:" + name, name, L"folder", Num(c, L"count") });
            }
        size_t others = all.size();
        if ((store && Flag(*store, L"unapproved_allowed")) || showUnapproved)
            all.push_back({ L"unapproved", T[L"Unapproved apps"], L"question", std::nullopt });

        auto tag = Where();
        std::wstring now;
        for (auto const& e : all)
        {
            now += e.tag + L"|" + (e.count ? std::to_wstring(*e.count) : L"") + L";";
            if (_wcsicmp(e.tag.c_str(), tag.c_str()) == 0)
                section.Text(e.label);
        }
        if (now == side)
            return;
        side = now;
        drawing = true;
        nav.MenuItems().Clear();
        for (size_t i = 0; i < all.size(); i++)
        {
            auto const& e = all[i];
            if (i == cats && cats < others)
            {
                NavigationViewItemHeader h;
                h.Content(box_value(T[L"Categories"]));
                nav.MenuItems().Append(h);
            }
            if (i == others)
                nav.MenuItems().Append(NavigationViewItemSeparator());
            NavigationViewItem item;
            item.Content(box_value(e.label));
            item.Tag(box_value(hstring(e.tag)));
            item.Icon(Icon(e.icon));
            if (e.count && *e.count > 0)
            {
                InfoBadge badge;
                badge.Value(static_cast<int32_t>(*e.count));
                // Only updates call for the person; the other numbers just say how many.
                if (e.tag != L"filter:updates")
                    badge.Style(Look(L"MyCount"));
                item.InfoBadge(badge);
            }
            nav.MenuItems().Append(item);
            if (_wcsicmp(e.tag.c_str(), tag.c_str()) == 0)
                nav.SelectedItem(item);
        }
        drawing = false;
    }

    // Where the person is, as the tag of a navigation entry.
    std::wstring StoreWindow::Where() const
    {
        return showUnapproved ? L"unapproved" : category.empty() ? L"filter:" + filter : L"category:" + category;
    }

    void StoreWindow::Go(std::wstring const& tag)
    {
        if (tag == Where())
            return;
        showUnapproved = tag == L"unapproved";
        category = tag.rfind(L"category:", 0) == 0 ? tag.substr(9) : L"";
        filter = tag.rfind(L"filter:", 0) == 0 ? tag.substr(7) : L"all";
        offset = 0;
        HideBanner();
        Load();
        scroll.ChangeView(nullptr, 0.0, nullptr, true);
    }

    void StoreWindow::Pager(int64_t total)
    {
        pager.Visibility(total > PageSize ? Visibility::Visible : Visibility::Collapsed);
        int64_t from = total > 0 ? offset + 1 : 0;
        int64_t to = (std::min)(offset + PageSize, total);
        range.Text(T.F(L"{from}–{to} of {total}",
                       { { L"from", std::to_wstring(from) }, { L"to", std::to_wstring(to) }, { L"total", std::to_wstring(total) } }));
        prev.IsEnabled(offset > 0);
        next.IsEnabled(to < total);
    }

    fire_and_forget StoreWindow::Load()
    {
        int id = ++loadId;
        poll.Stop();
        apartment_context ui;
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_list"));
        req.SetNamedValue(L"query", JsonValue::CreateStringValue(query));
        if (!category.empty())
            req.SetNamedValue(L"category", JsonValue::CreateStringValue(category));
        req.SetNamedValue(L"filter", JsonValue::CreateStringValue(filter));
        req.SetNamedValue(L"offset", JsonValue::CreateNumberValue((double)(showUnapproved ? 0 : offset)));
        req.SetNamedValue(L"limit", JsonValue::CreateNumberValue(showUnapproved ? 1.0 : (double)PageSize));
        std::optional<AgentError> err;
        JsonObject page{ nullptr };
        co_await resume_background();
        try
        {
            page = Call(req);
        }
        catch (AgentError const& e)
        {
            err = e;
        }
        co_await ui;
        if (id != loadId)
            co_return;
        if (err)
        {
            Log(L"agent: " + err->code + L": " + err->message);
            if (err->code == L"unavailable" && err->message.find(L"turned off") != std::wstring::npos)
                Banner(T[L"The app store is turned off on this device."], true);
            else if (err->code == L"unreachable" || err->code == L"untrusted")
                Banner(T[L"The store can't reach the MyDM agent."], true);
            else
                Banner(err->message, true);
            DrawSide(nullptr);
            list.Children().Clear();
            pager.Visibility(Visibility::Collapsed);
            co_return;
        }
        JsonObject store = Obj(page, L"store");
        DrawSide(&store);
        list.Children().Clear();
        if (showUnapproved)
        {
            note.Visibility(Visibility::Visible);
            note.Text(T[L"These apps aren't approved for this device. You can ask IT for one."]);
            JsonObject c;
            c.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_catalog"));
            c.SetNamedValue(L"query", JsonValue::CreateStringValue(query));
            c.SetNamedValue(L"offset", JsonValue::CreateNumberValue((double)offset));
            c.SetNamedValue(L"limit", JsonValue::CreateNumberValue((double)PageSize));
            std::optional<AgentError> cerr;
            JsonObject ans{ nullptr };
            co_await resume_background();
            try
            {
                ans = Call(c);
            }
            catch (AgentError const& e)
            {
                cerr = e;
            }
            co_await ui;
            if (id != loadId)
                co_return;
            if (cerr)
            {
                empty.Text(T.F(L"Unapproved apps can't be listed right now: {reason}", { { L"reason", cerr->message } }));
                empty.Visibility(Visibility::Visible);
                pager.Visibility(Visibility::Collapsed);
                co_return;
            }
            JsonObject cat = Obj(ans, L"catalog");
            JsonArray items = Arr(cat, L"items");
            for (auto const& v : items)
                if (v.ValueType() == JsonValueType::Object)
                    list.Children().Append(CatalogCard(v.GetObject()));
            Reflow();
            empty.Text(T[L"No apps match."]);
            empty.Visibility(items.Size() == 0 ? Visibility::Visible : Visibility::Collapsed);
            Pager(Num(cat, L"total"));
            co_return;
        }
        note.Visibility(Visibility::Collapsed);
        JsonArray apps = Arr(store, L"apps");
        bool installing = false;
        for (auto const& v : apps)
        {
            if (v.ValueType() != JsonValueType::Object)
                continue;
            auto a = v.GetObject();
            installing |= Str(a, L"state") == L"installing";
            list.Children().Append(AppCard(a));
        }
        Reflow();
        int64_t all = Num(Obj(store, L"counts"), L"all");
        empty.Text(all == 0 && query.empty() && category.empty() ? T[L"Your organization hasn't offered any apps yet."]
                                                                 : T[L"No apps match."]);
        empty.Visibility(apps.Size() == 0 ? Visibility::Visible : Visibility::Collapsed);
        Pager(Num(store, L"total"));
        if (installing)
            poll.Start();
    }

    // A card as the Gallery's: the picture at the left, what the app is beside it, and how it
    // stands with its button along the bottom.
    Border StoreWindow::AppTile(FrameworkElement picture, StackPanel what, StackPanel state, Button action)
    {
        Grid g;
        g.ColumnSpacing(16);
        g.RowSpacing(12);
        ColumnDefinition a, b;
        a.Width(GridLengthHelper::Auto());
        b.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        g.ColumnDefinitions().Append(a);
        g.ColumnDefinitions().Append(b);
        RowDefinition top, foot;
        top.Height(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        foot.Height(GridLengthHelper::Auto());
        g.RowDefinitions().Append(top);
        g.RowDefinitions().Append(foot);
        g.Children().Append(picture);
        Grid::SetColumn(what, 1);
        g.Children().Append(what);
        Grid bottom;
        bottom.ColumnSpacing(12);
        bottom.MinHeight(32);
        ColumnDefinition c, d;
        c.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        d.Width(GridLengthHelper::Auto());
        bottom.ColumnDefinitions().Append(c);
        bottom.ColumnDefinitions().Append(d);
        state.VerticalAlignment(VerticalAlignment::Center);
        bottom.Children().Append(state);
        if (action)
        {
            action.VerticalAlignment(VerticalAlignment::Center);
            Grid::SetColumn(action, 1);
            bottom.Children().Append(action);
        }
        Grid::SetRow(bottom, 1);
        Grid::SetColumn(bottom, 1);
        g.Children().Append(bottom);
        return Card(g);
    }

    UIElement StoreWindow::AppCard(JsonObject const& a)
    {
        StackPanel info;
        info.Spacing(2);
        auto name = Words(Str(a, L"name"), L"MyStrong");
        name.TextWrapping(TextWrapping::NoWrap);
        name.TextTrimming(TextTrimming::CharacterEllipsis);
        info.Children().Append(name);
        std::wstring meta = Join({ Str(a, L"publisher"), Str(a, L"kind") == L"driver"     ? T[L"Driver update"]
                                                          : Str(a, L"kind") == L"firmware" ? T[L"Firmware update"]
                                                                                           : L"",
                                   Str(a, L"category") });
        if (!meta.empty())
            info.Children().Append(Words(meta, L"MyCaption"));
        std::wstring desc = Str(a, L"description");
        if (!desc.empty())
        {
            auto d = Words(desc);
            d.MaxLines(2);
            d.TextTrimming(TextTrimming::WordEllipsis);
            info.Children().Append(d);
        }
        std::wstring state = Str(a, L"state"), v = Str(a, L"version"), inst = Str(a, L"installed_version");
        bool required = a.GetNamedBoolean(L"required", false);
        std::wstring line;
        std::wstring tone = L"off";
        if (state == L"installed")
        {
            line = T[required ? L"Installed by your organization" : L"Installed"] + (inst.empty() ? L"" : L" · " + inst);
            tone = L"good";
        }
        else if (state == L"update_available")
        {
            line = T.F(L"Installed {installed}, offered {version}", { { L"installed", inst.empty() ? L"?" : inst }, { L"version", v.empty() ? L"?" : v } });
            tone = L"attention";
        }
        else if (state == L"installing")
            line = T[L"Installing…"];
        else if (state == L"failed")
        {
            line = T.F(L"Failed: {reason}", { { L"reason", Str(a, L"detail").empty() ? L"?" : Str(a, L"detail") } });
            tone = L"bad";
        }
        else if (required)
            line = T[L"Waiting to be installed"];
        else
            line = v.empty() ? T[L"Not installed"] : T.F(L"Version {version}", { { L"version", v } });
        StackPanel foot;
        foot.Children().Append(Words(line, Toned(L"MyState", tone)));
        if (state == L"installing")
        {
            ProgressBar bar;
            bar.Margin(ThicknessHelper::FromLengths(0, 6, 0, 0));
            JsonObject p = Obj(a, L"progress");
            int64_t total = Num(p, L"total_bytes");
            if (p && Str(p, L"phase") == L"downloading" && total > 0)
                bar.Value((std::min)(100.0, 100.0 * (double)Num(p, L"done_bytes") / (double)total));
            else
                bar.IsIndeterminate(true);
            foot.Children().Append(bar);
        }
        std::wstring label;
        if (required)
            ; // the organization installs it by itself: nothing to press
        else if (state == L"available")
            label = T[L"Install"];
        else if (state == L"update_available")
            label = T[L"Update"];
        else if (state == L"failed")
            label = T[L"Try again"];
        Button act{ nullptr };
        if (!label.empty())
        {
            act = Button();
            act.Content(box_value(label));
            act.Style(Application::Current().Resources().Lookup(box_value(L"AccentButtonStyle")).as<Microsoft::UI::Xaml::Style>());
            act.MinWidth(96);
            std::wstring id = Str(a, L"id");
            Button b = act;
            act.Click([this, id, b](auto&&, auto&&) { Install(id, b); });
        }
        else if (!required && state == L"installing")
        {
            act = Button();
            act.Content(box_value(T[L"Installing…"]));
            act.IsEnabled(false);
            act.MinWidth(96);
        }
        // The agent answers with the app's category icon when it has none of its own.
        return AppTile(pictures.Get(Str(a, L"id"), Str(a, L"name"), 48), info, foot, act);
    }

    fire_and_forget StoreWindow::Install(std::wstring id, Button b)
    {
        apartment_context ui;
        b.IsEnabled(false);
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"install_app"));
        req.SetNamedValue(L"id", JsonValue::CreateStringValue(id));
        std::optional<AgentError> err;
        co_await resume_background();
        try
        {
            Call(req);
        }
        catch (AgentError const& e)
        {
            err = e;
        }
        co_await ui;
        if (err)
            Banner(T.F(L"Failed: {reason}", { { L"reason", err->message } }), true);
        Load();
    }

    UIElement StoreWindow::CatalogCard(JsonObject const& c)
    {
        StackPanel info;
        info.Spacing(2);
        std::wstring nm = Str(c, L"name");
        auto name = Words(nm, L"MyStrong");
        info.Children().Append(name);
        std::wstring source = Str(c, L"source");
        std::wstring meta = Join({ Str(c, L"publisher"), Str(c, L"version"),
                                   source.empty() ? L"" : T.F(L"From {source}", { { L"source", source } }) });
        if (!meta.empty())
            info.Children().Append(Words(meta, L"MyCaption"));
        std::wstring desc = Str(c, L"description");
        if (!desc.empty())
        {
            auto d = Words(desc);
            d.MaxLines(2);
            d.TextTrimming(TextTrimming::WordEllipsis);
            info.Children().Append(d);
        }
        StackPanel foot;
        JsonObject r = Obj(c, L"request");
        std::wstring state = r ? Str(r, L"state") : L"";
        if (r)
        {
            std::wstring w = state == L"pending" ? T[L"Requested"]
                             : state == L"approved" ? T[L"Approved, being prepared"]
                             : state == L"denied" ? T[L"Denied"]
                                                  : state;
            foot.Children().Append(Words(w, Toned(L"MyState", state == L"approved" ? L"good" : state == L"denied" ? L"bad" : L"attention")));
            std::wstring n = Str(r, L"note");
            if (!n.empty())
                foot.Children().Append(Words(T.F(L"Note from IT: {note}", { { L"note", n } }), L"MyCaption"));
        }
        Button act{ nullptr };
        if (!r || state == L"denied")
        {
            act = Button();
            act.Content(box_value(T[L"Request"]));
            act.MinWidth(96);
            act.Click([this, c](auto&&, auto&&) { Ask(c); });
        }
        return AppTile(pictures.Get(L"kind:apps", nm, 48), info, foot, act);
    }

    fire_and_forget StoreWindow::Ask(JsonObject c)
    {
        apartment_context ui;
        TextBox reason;
        reason.Header(box_value(T[L"Why do you need it? (optional)"]));
        reason.AcceptsReturn(true);
        reason.TextWrapping(TextWrapping::Wrap);
        reason.MaxLength(500);
        reason.Height(110);
        ContentDialog dlg;
        dlg.Title(box_value(T.F(L"Request {name}", { { L"name", Str(c, L"name") } })));
        dlg.Content(reason);
        dlg.PrimaryButtonText(T[L"Send request"]);
        dlg.CloseButtonText(T[L"Cancel"]);
        dlg.DefaultButton(ContentDialogButton::Primary);
        dlg.XamlRoot(window.Content().XamlRoot());
        if (co_await dlg.ShowAsync() != ContentDialogResult::Primary)
            co_return;
        JsonObject pkg;
        pkg.SetNamedValue(L"feed_id", JsonValue::CreateStringValue(Str(c, L"feed_id")));
        pkg.SetNamedValue(L"package_id", JsonValue::CreateStringValue(Str(c, L"package_id")));
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_request"));
        req.SetNamedValue(L"package", pkg);
        req.SetNamedValue(L"reason", JsonValue::CreateStringValue(reason.Text()));
        std::optional<AgentError> err;
        co_await resume_background();
        try
        {
            Call(req);
        }
        catch (AgentError const& e)
        {
            err = e;
        }
        co_await ui;
        if (err)
            Banner(T.F(L"Couldn't send: {reason}", { { L"reason", err->message } }), true);
        else
            Banner(T[L"Request sent. IT will look at it."], false);
        Load();
    }
}
