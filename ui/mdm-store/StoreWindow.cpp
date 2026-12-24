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

        Brush Res(wchar_t const* key)
        {
            return Application::Current().Resources().Lookup(box_value(key)).as<Brush>();
        }

        std::wstring Str(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key))
                return {};
            auto v = o.GetNamedValue(key);
            return v.ValueType() == JsonValueType::String ? std::wstring(v.GetString()) : std::wstring();
        }

        int64_t Num(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key))
                return 0;
            auto v = o.GetNamedValue(key);
            return v.ValueType() == JsonValueType::Number ? (int64_t)v.GetNumber() : 0;
        }

        bool Bool(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key))
                return false;
            auto v = o.GetNamedValue(key);
            return v.ValueType() == JsonValueType::Boolean && v.GetBoolean();
        }

        JsonObject Obj(JsonObject const& o, wchar_t const* key)
        {
            if (!o || !o.HasKey(key) || o.GetNamedValue(key).ValueType() != JsonValueType::Object)
                return nullptr;
            return o.GetNamedObject(key);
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
        window.Title(T[L"App Store"] + L" · MyDM");
        // The MyDM icon from this exe's resources (MyDM.Store.rc) in the title bar and taskbar.
        if (HICON icon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1)))
            window.AppWindow().SetIcon(winrt::Microsoft::UI::GetIconIdFromIcon(icon));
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
        window.Content(Build());
        MarkWindow(window, StoreKind);
        poll.Interval(std::chrono::seconds(2));
        poll.Tick([this](auto&&, auto&&) {
            poll.Stop();
            Load();
        });
        Load();
    }

    UIElement StoreWindow::Build()
    {
        Grid root;
        RowDefinition r0, r1;
        r0.Height(GridLengthHelper::Auto());
        r1.Height(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        root.RowDefinitions().Append(r0);
        root.RowDefinitions().Append(r1);

        // Header: title and search.
        Grid head;
        head.Padding(ThicknessHelper::FromLengths(24, 14, 24, 14));
        head.ColumnSpacing(16);
        head.Background(Res(L"LayerFillColorDefaultBrush"));
        ColumnDefinition c0, c1, c2;
        c0.Width(GridLengthHelper::FromPixels(232));
        c1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c1.MaxWidth(640);
        c2.Width(GridLengthHelper::Auto());
        head.ColumnDefinitions().Append(c0);
        head.ColumnDefinitions().Append(c1);
        head.ColumnDefinitions().Append(c2);
        StackPanel brand;
        brand.Orientation(Orientation::Horizontal);
        brand.Spacing(10);
        brand.VerticalAlignment(VerticalAlignment::Center);
        FontIcon bag;
        bag.Glyph(L"");
        bag.FontSize(22);
        brand.Children().Append(bag);
        auto title = Words(T[L"App Store"], 20);
        title.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        brand.Children().Append(title);
        head.Children().Append(brand);
        search.PlaceholderText(T[L"Search apps"]);
        search.Text(query);
        Automation::AutomationProperties::SetName(search, T[L"Search apps"]);
        typing.Interval(std::chrono::milliseconds(250));
        typing.Tick([this](auto&&, auto&&) {
            typing.Stop();
            std::wstring q(search.Text());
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
        Grid::SetColumn(search, 1);
        head.Children().Append(search);
        Button refresh;
        refresh.Content(box_value(T[L"Refresh"]));
        refresh.Click([this](auto&&, auto&&) {
            HideBanner();
            Load();
        });
        Grid::SetColumn(refresh, 2);
        head.Children().Append(refresh);
        root.Children().Append(head);

        // Body: filters on the left, the list on the right.
        Grid body;
        Grid::SetRow(body, 1);
        ColumnDefinition b0, b1;
        b0.Width(GridLengthHelper::FromPixels(256));
        b1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        body.ColumnDefinitions().Append(b0);
        body.ColumnDefinitions().Append(b1);
        StackPanel side;
        side.Padding(ThicknessHelper::FromLengths(12, 18, 12, 18));
        side.Spacing(4);
        filters.Spacing(2);
        cats.Spacing(2);
        side.Children().Append(filters);
        catHead.Text(T[L"Categories"]);
        catHead.Margin(ThicknessHelper::FromLengths(12, 20, 0, 6));
        catHead.Opacity(0.7);
        catHead.FontSize(12);
        catHead.Visibility(Visibility::Collapsed);
        side.Children().Append(catHead);
        side.Children().Append(cats);
        unapproved.Header(box_value(T[L"Show unapproved apps"]));
        unapproved.Margin(ThicknessHelper::FromLengths(12, 22, 0, 0));
        unapproved.Visibility(Visibility::Collapsed);
        unapproved.IsOn(showUnapproved);
        unapproved.Toggled([this](auto&&, auto&&) {
            if (unapproved.IsOn() == showUnapproved)
                return;
            showUnapproved = unapproved.IsOn();
            offset = 0;
            HideBanner();
            Load();
        });
        side.Children().Append(unapproved);
        ScrollViewer sideScroll;
        sideScroll.Content(side);
        sideScroll.Background(Res(L"LayerFillColorDefaultBrush"));
        body.Children().Append(sideScroll);

        StackPanel main;
        main.Padding(ThicknessHelper::FromLengths(28, 20, 28, 32));
        main.Spacing(8);
        banner.IsClosable(true);
        banner.IsOpen(false);
        main.Children().Append(banner);
        section.FontSize(18);
        section.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        section.Visibility(Visibility::Collapsed);
        main.Children().Append(section);
        note.TextWrapping(TextWrapping::Wrap);
        note.Opacity(0.75);
        note.Visibility(Visibility::Collapsed);
        main.Children().Append(note);
        list.Spacing(10);
        main.Children().Append(list);
        empty.HorizontalAlignment(HorizontalAlignment::Center);
        empty.Margin(ThicknessHelper::FromLengths(0, 60, 0, 0));
        empty.Opacity(0.7);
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
        range.VerticalAlignment(VerticalAlignment::Center);
        range.Opacity(0.7);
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
        Grid::SetColumn(scroll, 1);
        body.Children().Append(scroll);
        root.Children().Append(body);
        return root;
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
        auto head = Words(T[L"About MyDM"], 12);
        head.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        head.Opacity(0.7);
        about.Children().Append(head);
        auto version = fact(L"about.version", L"");
        about.Children().Append(Words(Join({ version.empty() ? L"" : T.F(L"Version {version}", { { L"version", version } }),
                                             fact(L"about.copyright", L"\u00A9 MyDM contributors"),
                                             T.F(L"License: {license}", { { L"license", fact(L"about.license", L"LGPL-3.0-only") } }) }),
                                       12, true));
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

    Button StoreWindow::NavButton(std::wstring const& label, std::optional<int64_t> count, bool current,
                                  std::function<void()> click)
    {
        Grid g;
        g.HorizontalAlignment(HorizontalAlignment::Stretch);
        ColumnDefinition a, b;
        a.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        b.Width(GridLengthHelper::Auto());
        g.ColumnDefinitions().Append(a);
        g.ColumnDefinitions().Append(b);
        auto l = Words(label);
        l.TextWrapping(TextWrapping::NoWrap);
        l.TextTrimming(TextTrimming::CharacterEllipsis);
        if (current)
            l.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        g.Children().Append(l);
        if (count)
        {
            auto c = Words(std::to_wstring(*count), 14, true);
            Grid::SetColumn(c, 1);
            g.Children().Append(c);
        }
        Button btn;
        btn.Content(g);
        btn.HorizontalAlignment(HorizontalAlignment::Stretch);
        btn.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        btn.Background(current ? Res(L"SubtleFillColorSecondaryBrush") : Brush(SolidColorBrush(Colors::Transparent())));
        btn.BorderThickness(ThicknessHelper::FromUniformLength(0));
        btn.Padding(ThicknessHelper::FromLengths(12, 7, 12, 7));
        if (current)
            btn.Foreground(Res(L"AccentTextFillColorPrimaryBrush"));
        btn.Click([click](auto&&, auto&&) { click(); });
        return btn;
    }

    void StoreWindow::DrawSide(JsonObject const* store)
    {
        filters.Children().Clear();
        JsonObject counts = store ? Obj(*store, L"counts") : nullptr;
        std::pair<wchar_t const*, wchar_t const*> fs[] = {
            { L"all", L"All" }, { L"installed", L"Installed" }, { L"available", L"Available" }, { L"updates", L"Updates" }
        };
        for (auto const& [key, label] : fs)
        {
            std::optional<int64_t> n;
            if (counts)
                n = Num(counts, key);
            std::wstring k = key;
            filters.Children().Append(NavButton(T[label], n, !showUnapproved && filter == k, [this, k] {
                showUnapproved = false;
                unapproved.IsOn(false);
                filter = k;
                offset = 0;
                Load();
            }));
        }
        cats.Children().Clear();
        JsonArray list_ = store ? Arr(*store, L"categories") : JsonArray();
        bool any = list_.Size() > 0;
        catHead.Visibility(any ? Visibility::Visible : Visibility::Collapsed);
        if (any)
        {
            cats.Children().Append(NavButton(T[L"All categories"], std::nullopt, category.empty(), [this] {
                category.clear();
                offset = 0;
                Load();
            }));
            for (auto const& v : list_)
            {
                if (v.ValueType() != JsonValueType::Object)
                    continue;
                auto c = v.GetObject();
                std::wstring name = Str(c, L"name");
                bool cur = _wcsicmp(name.c_str(), category.c_str()) == 0;
                cats.Children().Append(NavButton(name, Num(c, L"count"), cur, [this, name] {
                    category = name;
                    offset = 0;
                    Load();
                }));
            }
        }
        unapproved.Visibility(store && Bool(*store, L"unapproved_allowed") ? Visibility::Visible : Visibility::Collapsed);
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
            section.Visibility(Visibility::Visible);
            note.Visibility(Visibility::Visible);
            section.Text(T[L"Unapproved apps"]);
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
            empty.Text(T[L"No apps match."]);
            empty.Visibility(items.Size() == 0 ? Visibility::Visible : Visibility::Collapsed);
            Pager(Num(cat, L"total"));
            co_return;
        }
        section.Visibility(Visibility::Collapsed);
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
        int64_t all = Num(Obj(store, L"counts"), L"all");
        empty.Text(all == 0 && query.empty() && category.empty() ? T[L"Your organization hasn't offered any apps yet."]
                                                                 : T[L"No apps match."]);
        empty.Visibility(apps.Size() == 0 ? Visibility::Visible : Visibility::Collapsed);
        Pager(Num(store, L"total"));
        if (installing)
            poll.Start();
    }

    Border StoreWindow::Card(FrameworkElement icon, FrameworkElement info, FrameworkElement action)
    {
        Grid g;
        g.ColumnSpacing(14);
        ColumnDefinition a, b, c;
        a.Width(GridLengthHelper::Auto());
        b.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c.Width(GridLengthHelper::Auto());
        g.ColumnDefinitions().Append(a);
        g.ColumnDefinitions().Append(b);
        g.ColumnDefinitions().Append(c);
        g.Children().Append(icon);
        Grid::SetColumn(info, 1);
        g.Children().Append(info);
        if (action)
        {
            action.VerticalAlignment(VerticalAlignment::Center);
            Grid::SetColumn(action, 2);
            g.Children().Append(action);
        }
        Border card;
        card.Child(g);
        card.Padding(ThicknessHelper::FromUniformLength(14));
        card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
        card.BorderThickness(ThicknessHelper::FromUniformLength(1));
        card.BorderBrush(Res(L"CardStrokeColorDefaultBrush"));
        card.Background(Res(L"CardBackgroundFillColorDefaultBrush"));
        return card;
    }

    FrameworkElement StoreWindow::Letter(std::wstring const& name)
    {
        Border b;
        b.Width(48);
        b.Height(48);
        b.CornerRadius(CornerRadiusHelper::FromUniformRadius(10));
        b.VerticalAlignment(VerticalAlignment::Top);
        b.Background(Res(L"SubtleFillColorSecondaryBrush"));
        std::wstring l = name.empty() ? L"?" : std::wstring(1, (wchar_t)towupper(name[0]));
        auto t = Words(l, 20, true);
        t.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        t.HorizontalAlignment(HorizontalAlignment::Center);
        t.VerticalAlignment(VerticalAlignment::Center);
        b.Child(t);
        return b;
    }

    FrameworkElement StoreWindow::Icon(JsonObject const& a)
    {
        std::wstring id = Str(a, L"id");
        // The agent answers with the app's category icon when it has none of its own.
        return Icon(id, Str(a, L"name"));
    }

    // The icon the agent has for `id`; until it is there, and with an older agent, the first letter.
    FrameworkElement StoreWindow::Icon(std::wstring const& id, std::wstring const& name)
    {
        Grid host;
        host.Width(48);
        host.Height(48);
        host.VerticalAlignment(VerticalAlignment::Top);
        host.Children().Append(Letter(name));
        FillIcon(host, id);
        return host;
    }

    fire_and_forget StoreWindow::FillIcon(Grid host, std::wstring id)
    {
        apartment_context ui;
        auto it = icons.find(id);
        BitmapImage bmp{ nullptr };
        if (it != icons.end())
        {
            bmp = it->second;
        }
        else
        {
            JsonObject req;
            req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_icon"));
            req.SetNamedValue(L"id", JsonValue::CreateStringValue(id));
            std::vector<uint8_t> data;
            co_await resume_background();
            try
            {
                data = Base64(Str(Obj(Call(req), L"icon"), L"data"));
            }
            catch (AgentError const&)
            {
            }
            co_await ui;
            if (!data.empty())
            {
                try
                {
                    Windows::Storage::Streams::InMemoryRandomAccessStream ms;
                    Windows::Storage::Streams::DataWriter w(ms.GetOutputStreamAt(0));
                    w.WriteBytes(data);
                    co_await w.StoreAsync();
                    w.DetachStream();
                    ms.Seek(0);
                    bmp = BitmapImage();
                    co_await bmp.SetSourceAsync(ms);
                }
                catch (hresult_error const&)
                {
                    bmp = nullptr;
                }
            }
            icons.emplace(id, bmp);
        }
        if (bmp)
        {
            Image img;
            img.Source(bmp);
            img.Width(48);
            img.Height(48);
            img.Stretch(Stretch::Uniform);
            host.Children().Clear();
            host.Children().Append(img);
        }
    }

    UIElement StoreWindow::AppCard(JsonObject const& a)
    {
        StackPanel info;
        info.Spacing(2);
        auto name = Words(Str(a, L"name"), 15);
        name.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        name.TextWrapping(TextWrapping::NoWrap);
        name.TextTrimming(TextTrimming::CharacterEllipsis);
        info.Children().Append(name);
        std::wstring meta = Join({ Str(a, L"publisher"), Str(a, L"kind") == L"driver" ? T[L"Driver update"] : L"",
                                   Str(a, L"category") });
        if (!meta.empty())
            info.Children().Append(Words(meta, 12.5, true));
        std::wstring desc = Str(a, L"description");
        if (!desc.empty())
        {
            auto d = Words(desc);
            d.MaxLines(2);
            d.TextTrimming(TextTrimming::WordEllipsis);
            d.Opacity(0.85);
            info.Children().Append(d);
        }
        std::wstring state = Str(a, L"state"), v = Str(a, L"version"), inst = Str(a, L"installed_version");
        std::wstring line;
        Brush tone{ nullptr };
        if (state == L"installed")
        {
            line = T[L"Installed"] + (inst.empty() ? L"" : L" · " + inst);
            tone = Res(L"SystemFillColorSuccessBrush");
        }
        else if (state == L"update_available")
        {
            line = T.F(L"Installed {installed}, offered {version}", { { L"installed", inst.empty() ? L"?" : inst }, { L"version", v.empty() ? L"?" : v } });
            tone = Res(L"SystemFillColorCautionBrush");
        }
        else if (state == L"installing")
            line = T[L"Installing…"];
        else if (state == L"failed")
        {
            line = T.F(L"Failed: {reason}", { { L"reason", Str(a, L"detail").empty() ? L"?" : Str(a, L"detail") } });
            tone = Res(L"SystemFillColorCriticalBrush");
        }
        else
            line = v.empty() ? T[L"Not installed"] : T.F(L"Version {version}", { { L"version", v } });
        auto st = Words(line, 12.5);
        st.Margin(ThicknessHelper::FromLengths(0, 4, 0, 0));
        if (tone)
            st.Foreground(tone);
        info.Children().Append(st);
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
            info.Children().Append(bar);
        }
        std::wstring label;
        if (state == L"available")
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
        else if (state == L"installing")
        {
            act = Button();
            act.Content(box_value(T[L"Installing…"]));
            act.IsEnabled(false);
            act.MinWidth(96);
        }
        return Card(Icon(a), info, act);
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
        auto name = Words(nm, 15);
        name.FontWeight(Windows::UI::Text::FontWeight{ 600 });
        info.Children().Append(name);
        std::wstring source = Str(c, L"source");
        std::wstring meta = Join({ Str(c, L"publisher"), Str(c, L"version"),
                                   source.empty() ? L"" : T.F(L"From {source}", { { L"source", source } }) });
        if (!meta.empty())
            info.Children().Append(Words(meta, 12.5, true));
        std::wstring desc = Str(c, L"description");
        if (!desc.empty())
        {
            auto d = Words(desc);
            d.MaxLines(2);
            d.TextTrimming(TextTrimming::WordEllipsis);
            d.Opacity(0.85);
            info.Children().Append(d);
        }
        JsonObject r = Obj(c, L"request");
        std::wstring state = r ? Str(r, L"state") : L"";
        if (r)
        {
            std::wstring w = state == L"pending" ? T[L"Requested"]
                             : state == L"approved" ? T[L"Approved, being prepared"]
                             : state == L"denied" ? T[L"Denied"]
                                                  : state;
            auto s = Words(w, 12.5);
            s.Margin(ThicknessHelper::FromLengths(0, 4, 0, 0));
            s.Foreground(state == L"approved" ? Res(L"SystemFillColorSuccessBrush")
                         : state == L"denied" ? Res(L"SystemFillColorCriticalBrush")
                                              : Res(L"SystemFillColorCautionBrush"));
            info.Children().Append(s);
            std::wstring n = Str(r, L"note");
            if (!n.empty())
                info.Children().Append(Words(T.F(L"Note from IT: {note}", { { L"note", n } }), 12.5));
        }
        Button act{ nullptr };
        if (!r || state == L"denied")
        {
            act = Button();
            act.Content(box_value(T[L"Request"]));
            act.MinWidth(96);
            act.Click([this, c](auto&&, auto&&) { Ask(c); });
        }
        return Card(Icon(L"kind:apps", nm), info, act);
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
