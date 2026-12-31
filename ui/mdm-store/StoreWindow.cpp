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
        // `store_list` category for the apps without one (mdm_core::store NO_CATEGORY): no real
        // category can have this name.
        constexpr wchar_t NoCategory[] = L"\x01";

        // What names an app of a list for as long as it is there.
        std::wstring KeyOf(Json const& a, bool unapproved)
        {
            return unapproved ? L"catalog:" + Str(a, L"feed_id") + L"/" + Str(a, L"package_id") : Str(a, L"id");
        }

        // A tooltip is for a glance: the details have the whole text.
        std::wstring Tip(std::wstring const& line, std::wstring const& about)
        {
            if (about.empty())
                return line;
            return line + L"\n\n" + (about.size() > 500 ? about.substr(0, 499) + L"…" : about);
        }

        // The words a person reads as one line in a card.
        std::wstring OneLine(std::wstring s)
        {
            for (auto& c : s)
                if (c == L'\n' || c == L'\r')
                    c = L' ';
            return s;
        }

        // Why it didn't install: the common reasons in the user's language (an older agent doesn't
        // name them), then what the installer printed.
        std::wstring Failure(Text const& t, Json const& x)
        {
            auto r = Obj(x, L"reason");
            if (!r || Str(r, L"text").empty())
                return Str(x, L"detail").empty() ? L"?" : Str(x, L"detail");
            auto v = Obj(r, L"values");
            auto of = [&](wchar_t const* key) { return v ? Str(v, key) : std::wstring(); };
            auto said = t.F(Str(r, L"text"), { { L"name", of(L"name") }, { L"code", of(L"code") },
                                               { L"version", of(L"version") }, { L"wanted", of(L"wanted") } });
            auto more = Str(r, L"more");
            return more.empty() ? said : said + L": " + more;
        }

        // What an install does now. The tray hands over a sentence for each kind; picking the kind
        // mirrors `kind` in ui/mdm-ui-core/src/step.rs.
        std::wstring StepKind(Json const& p)
        {
            auto phase = p ? Str(p, L"phase") : std::wstring();
            bool behind = p && !Str(p, L"waiting_for").empty();
            if (phase == L"downloading")
                return Num(p, L"total_bytes") > 0 ? L"downloading" : L"downloading_unknown";
            if (phase == L"verifying")
                return L"checking";
            if (phase == L"ready")
                return behind ? L"ready_behind" : L"ready";
            if (phase == L"queued" && behind)
                return L"behind";
            if (phase == L"queued")
            {
                auto waits = Str(p, L"waits");
                for (auto known : { L"network", L"server", L"retry", L"round" })
                    if (waits == known)
                        return waits;
            }
            if (phase == L"starting" || phase == L"installing" || phase == L"finishing")
                return phase;
            return L"getting_ready";
        }

        // -1: not known, the bar then only moves.
        int StepPercent(Json const& p)
        {
            if (StepKind(p) != L"downloading")
                return -1;
            return static_cast<int>((std::min)(int64_t(100), 100 * Num(p, L"done_bytes") / Num(p, L"total_bytes")));
        }

        // As the tray writes sizes in its notification.
        std::wstring Size(int64_t bytes)
        {
            wchar_t buf[64]{};
            if (FAILED(StrFormatByteSizeEx(static_cast<ULONGLONG>(bytes), SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT, buf, ARRAYSIZE(buf))))
                return std::to_wstring(bytes);
            return buf;
        }

        std::wstring StepLine(Text const& t, Json const& p)
        {
            auto name = p ? Str(p, L"waiting_for") : std::wstring();
            if (name == L"Windows updates")
                name = t[name];
            auto line = t.F(L"step." + StepKind(p) + L".line",
                            { { L"done", Size(p ? Num(p, L"done_bytes") : 0) },
                              { L"total", Size(p ? Num(p, L"total_bytes") : 0) },
                              { L"name", name } });
            int percent = StepPercent(p);
            return percent < 0 ? line : line + L" (" + std::to_wstring(percent) + L" %)";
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

        // The agent's "2026-12-25T08:15:30.123Z" in this PC's time zone; false when it isn't one.
        bool LocalTime(std::wstring const& iso, SYSTEMTIME& local)
        {
            SYSTEMTIME utc{};
            if (swscanf_s(iso.c_str(), L"%4hu-%2hu-%2huT%2hu:%2hu:%2hu", &utc.wYear, &utc.wMonth, &utc.wDay, &utc.wHour,
                          &utc.wMinute, &utc.wSecond) != 6)
                return false;
            return SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local) != 0;
        }

        // Counts days, to tell today and yesterday.
        int64_t DayOf(SYSTEMTIME t)
        {
            t.wHour = t.wMinute = t.wSecond = t.wMilliseconds = 0;
            FILETIME f{};
            SystemTimeToFileTime(&t, &f);
            return static_cast<int64_t>((static_cast<uint64_t>(f.dwHighDateTime) << 32 | f.dwLowDateTime) / 864000000000ull);
        }

        std::wstring DateText(SYSTEMTIME const& t, std::wstring const& language)
        {
            wchar_t buf[128];
            int n = GetDateFormatEx(language.c_str(), DATE_LONGDATE, &t, nullptr, buf, 128, nullptr);
            if (n == 0)
                n = GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, DATE_LONGDATE, &t, nullptr, buf, 128, nullptr);
            return n > 0 ? buf : L"";
        }

        std::wstring TimeText(SYSTEMTIME const& t)
        {
            wchar_t buf[64];
            return GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, TIME_NOSECONDS, &t, nullptr, buf, 64) > 0 ? buf : L"";
        }
    }

    StoreWindow::StoreWindow()
    {
        T.Load();
        view = ViewOf(T[L"view.store"], AppView::Tiles);
        auto frame = MakeFrame(window, T[L"App Store"] + L" · MyDM", StoreKind, 1180, 800, 900);
        nav = frame.nav;
        bar = frame.bar;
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
            else if (a == L"--history")
                showHistory = true;
            else if (a == L"--query" && i + 1 < argc)
                query = argv[++i];
            else if (a == L"--filter" && i + 1 < argc)
                filter = argv[++i];
            else if (a == L"--view" && i + 1 < argc)
                view = ViewOf(argv[++i], view);
            else if (a == L"--app" && i + 1 < argc)
                openFirst = argv[++i];
        }
        LocalFree(argv);
        if (!windowed)
            if (auto p = window.AppWindow().Presenter().try_as<Microsoft::UI::Windowing::OverlappedPresenter>())
                p.Maximize();
        frame.bar.Content(SearchBox());
        nav.Content(Build());
        DrawSide(nullptr);
        // About MyDM at the foot of the navigation, where Windows' apps and the MyDM window have it
        // (owner, 30 Dec 2026). It opens a box and never becomes the selected page.
        NavigationViewItem aboutItem;
        aboutItem.Content(box_value(T[L"About MyDM"]));
        aboutItem.Icon(Icon(L"info"));
        aboutItem.Tag(box_value(hstring(L"about")));
        aboutItem.SelectsOnInvoked(false);
        nav.FooterMenuItems().Append(aboutItem);
        nav.ItemInvoked([this](auto&&, NavigationViewItemInvokedEventArgs const& e) {
            if (auto c = e.InvokedItemContainer())
                if (auto tag = c.Tag().try_as<hstring>(); tag && *tag == L"about")
                    ShowAbout();
        });
        nav.SelectionChanged([this](auto&&, NavigationViewSelectionChangedEventArgs const& e) {
            auto item = e.SelectedItem().try_as<NavigationViewItem>();
            if (item && !drawing)
                Go(unbox_value<hstring>(item.Tag()).c_str());
        });
        // The entry of the list the details were opened from leads back to it.
        nav.ItemInvoked([this](auto&&, auto&&) {
            if (!opened.empty())
                Close();
        });
        bar.BackRequested([this](auto&&, auto&&) { Close(); });
        poll.Tick([this](auto&&, auto&&) {
            // Not under an open View menu: the next tick draws the list again.
            if (viewButton && viewButton.Flyout().IsOpen())
                return;
            poll.Stop();
            Load(true);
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
            ShowDetails(false);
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
        StackPanel main = page;
        main.Padding(ThicknessHelper::FromLengths(36, 24, 36, 36));
        main.Spacing(12);
        head.ColumnSpacing(8);
        ColumnDefinition c0, c1, c2, c3;
        c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c1.Width(GridLengthHelper::Auto());
        c2.Width(GridLengthHelper::Auto());
        c3.Width(GridLengthHelper::Auto());
        head.ColumnDefinitions().Append(c0);
        head.ColumnDefinitions().Append(c1);
        head.ColumnDefinitions().Append(c2);
        head.ColumnDefinitions().Append(c3);
        section.Style(Look(L"MyTitle"));
        Automation::AutomationProperties::SetHeadingLevel(section, Automation::Peers::AutomationHeadingLevel::Level1);
        head.Children().Append(section);
        // Asks the agent to look for changes; the list comes again once it has.
        auto refresh = checker.Button(T[L"Refresh"], false);
        refresh.Click([this](auto&&, auto&&) { HideBanner(); });
        checker.over = [this](std::wstring const&, bool) { Load(); };
        auto said = checker.Line();
        said.MaxWidth(360);
        said.TextAlignment(TextAlignment::Right);
        Grid::SetColumn(said, 1);
        head.Children().Append(said);
        auto look = ViewButton(T[L"View"],
                               { { AppView::Icons, T[L"Large icons"] },
                                 { AppView::Tiles, T[L"Tiles"] },
                                 { AppView::List, T[L"List"] },
                                 { AppView::Details, T[L"Details"] } },
                               view, L"store", [this](AppView v) {
                                   view = v;
                                   Load();
                               });
        viewButton = look;
        Grid::SetColumn(look, 2);
        head.Children().Append(look);
        Grid::SetColumn(refresh, 3);
        head.Children().Append(refresh);
        main.Children().Append(head);
        note.Style(Look(L"MyBodyDim"));
        note.TextWrapping(TextWrapping::Wrap);
        note.Visibility(Visibility::Collapsed);
        main.Children().Append(note);
        banner.IsClosable(true);
        banner.IsOpen(false);
        main.Children().Append(banner);
        updateAll.Style(Application::Current().Resources().Lookup(box_value(L"AccentButtonStyle")).as<Microsoft::UI::Xaml::Style>());
        updateAll.Visibility(Visibility::Collapsed);
        updateAll.Click([this](auto&&, auto&&) { InstallUpdates(); });
        main.Children().Append(updateAll);
        list.SizeChanged([this](auto&&, SizeChangedEventArgs const& e) {
            if (e.NewSize().Width != e.PreviousSize().Width)
                Reflow(list, Narrowest());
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
        details.Padding(ThicknessHelper::FromLengths(36, 24, 36, 36));
        details.Spacing(16);
        details.MaxWidth(900);
        details.HorizontalAlignment(HorizontalAlignment::Left);
        details.Visibility(Visibility::Collapsed);
        Grid both;
        both.Children().Append(main);
        both.Children().Append(details);
        scroll.Content(both);
        // Back, as in the browser and the Gallery.
        for (auto [key, with] : { std::pair{ Windows::System::VirtualKey::Escape, Windows::System::VirtualKeyModifiers::None },
                                  std::pair{ Windows::System::VirtualKey::Left, Windows::System::VirtualKeyModifiers::Menu } })
        {
            Microsoft::UI::Xaml::Input::KeyboardAccelerator back;
            back.Key(key);
            back.Modifiers(with);
            back.Invoked([this](auto&&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const& e) {
                if (opened.empty())
                    return;
                e.Handled(true);
                Close();
            });
            scroll.KeyboardAccelerators().Append(back);
        }
        scroll.KeyboardAcceleratorPlacementMode(Microsoft::UI::Xaml::Input::KeyboardAcceleratorPlacementMode::Hidden);
        return scroll;
    }

    // The About MyDM box, opened from the foot of the navigation.
    fire_and_forget StoreWindow::ShowAbout()
    {
        ContentDialog dlg;
        dlg.Title(box_value(T[L"About MyDM"]));
        dlg.Content(About());
        dlg.CloseButtonText(T[L"Close"]);
        dlg.DefaultButton(ContentDialogButton::Close);
        dlg.XamlRoot(window.Content().XamlRoot());
        co_await dlg.ShowAsync();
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
        about.Spacing(6);
        about.Children().Append(Words(L"MyDM Device Management", L"MyStrong"));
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
            { L"history", T[L"History"], L"history", std::nullopt },
        };
        size_t cats = all.size();
        for (auto const& v : store ? Arr(*store, L"categories") : JsonArray())
            if (v.ValueType() == JsonValueType::Object)
            {
                auto c = v.GetObject();
                auto name = Str(c, L"name");
                // MyDM's own category is translated, an admin's isn't.
                all.push_back({ L"category:" + name, name == L"Windows updates" ? T[L"Windows updates"] : name, L"folder", Num(c, L"count") });
            }
        // Last: the apps without a category, so that the numbers add up.
        if (store && store->HasKey(L"uncategorized"))
            all.push_back({ std::wstring(L"category:") + NoCategory, T[L"No category"], L"folder", Num(*store, L"uncategorized") });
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
        return showUnapproved ? L"unapproved" : showHistory ? L"history" : category.empty() ? L"filter:" + filter : L"category:" + category;
    }

    void StoreWindow::Go(std::wstring const& tag)
    {
        if (tag == Where())
            return;
        showUnapproved = tag == L"unapproved";
        showHistory = tag == L"history";
        category = tag.rfind(L"category:", 0) == 0 ? tag.substr(9) : L"";
        filter = tag.rfind(L"filter:", 0) == 0 ? tag.substr(7) : L"all";
        offset = 0;
        HideBanner();
        ShowDetails(false);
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

    // Look again by itself: shortly while something installs, so the bars move, else now and then,
    // because an install can also start elsewhere (a required app, the tray).
    void StoreWindow::LookAgain(bool soon)
    {
        poll.Interval(std::chrono::seconds(soon ? 1 : 5));
        poll.Start();
    }

    // `quiet`: a look by itself, which draws the list again only when something changed.
    fire_and_forget StoreWindow::Load(bool quiet)
    {
        int id = ++loadId;
        poll.Stop();
        if (!opened.empty())
        {
            LoadDetails(id, quiet);
            co_return;
        }
        apartment_context ui;
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_list"));
        req.SetNamedValue(L"query", JsonValue::CreateStringValue(query));
        if (!category.empty())
            req.SetNamedValue(L"category", JsonValue::CreateStringValue(category));
        req.SetNamedValue(L"filter", JsonValue::CreateStringValue(filter));
        req.SetNamedValue(L"offset", JsonValue::CreateNumberValue((double)(showUnapproved || showHistory ? 0 : offset)));
        req.SetNamedValue(L"limit", JsonValue::CreateNumberValue(showUnapproved || showHistory ? 1.0 : (double)PageSize));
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
            // The agent may just be starting again: what is shown stays.
            if (quiet && err->code == L"unreachable")
            {
                LookAgain(false);
                co_return;
            }
            if (err->code == L"unavailable" && err->message.find(L"turned off") != std::wstring::npos)
                Banner(T[L"The app store is turned off on this device."], true);
            else if (err->code == L"unreachable" || err->code == L"untrusted")
                Banner(T[L"The store can't reach the MyDM agent."], true);
            else
                Banner(err->message, true);
            DrawSide(nullptr);
            ShowUpdateAll(nullptr);
            list.Children().Clear();
            pager.Visibility(Visibility::Collapsed);
            co_return;
        }
        JsonObject store = Obj(page, L"store");
        ShowUpdateAll(&store);
        std::wstring now(req.Stringify() + store.Stringify());
        if (quiet && now == seen && !showUnapproved && !showHistory)
        {
            LookAgain(false);
            co_return;
        }
        seen = now;
        DrawSide(&store);
        // The category went with its last app: back to all of them.
        if (!category.empty() && side.find(L"category:" + category) == std::wstring::npos)
        {
            bool there = false;
            for (auto const& v : Arr(store, L"categories"))
                there |= v.ValueType() == JsonValueType::Object && _wcsicmp(Str(v.GetObject(), L"name").c_str(), category.c_str()) == 0;
            if (!there)
            {
                Go(L"filter:all");
                co_return;
            }
        }
        list.Children().Clear();
        // The history is always a list by day.
        viewButton.Visibility(showHistory ? Visibility::Collapsed : Visibility::Visible);
        if (showHistory)
        {
            LoadHistory(id);
            co_return;
        }
        // Rows of a list lie closer together than cards.
        bool rows = view == AppView::List || view == AppView::Details;
        list.ColumnSpacing(rows ? 8 : 12);
        list.RowSpacing(rows ? 4 : 12);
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
                    list.Children().Append(Draw(CatalogEntry(v.GetObject())));
            Reflow(list, CardWidth(view));
            empty.Text(T[L"No apps match."]);
            empty.Visibility(items.Size() == 0 ? Visibility::Visible : Visibility::Collapsed);
            Pager(Num(cat, L"total"));
            returnTo.clear();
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
            installing |= Str(a, L"state") == L"installing" && Str(a, L"restart").empty();
            auto e = AppEntry(a);
            if (!openFirst.empty() && (_wcsicmp(openFirst.c_str(), e.name.c_str()) == 0 || openFirst == e.picture))
            {
                openFirst.clear();
                Open(a, false);
                co_return;
            }
            list.Children().Append(Draw(e));
        }
        returnTo.clear();
        Reflow(list, CardWidth(view));
        int64_t all = Num(Obj(store, L"counts"), L"all");
        empty.Text(all == 0 && query.empty() && category.empty() ? T[L"Your organization hasn't offered any apps yet."]
                                                                 : T[L"No apps match."]);
        empty.Visibility(apps.Size() == 0 ? Visibility::Visible : Visibility::Collapsed);
        Pager(Num(store, L"total"));
        LookAgain(installing);
    }

    // What was installed, updated and removed in the last year, newest first, under its day.
    fire_and_forget StoreWindow::LoadHistory(int id)
    {
        apartment_context ui;
        note.Text(T[L"What was installed, updated and removed on this device in the last year."]);
        note.Visibility(Visibility::Visible);
        empty.Visibility(Visibility::Collapsed);
        list.RowSpacing(4);
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_history"));
        req.SetNamedValue(L"query", JsonValue::CreateStringValue(query));
        req.SetNamedValue(L"offset", JsonValue::CreateNumberValue((double)offset));
        req.SetNamedValue(L"limit", JsonValue::CreateNumberValue((double)PageSize));
        std::optional<AgentError> err;
        JsonObject ans{ nullptr };
        co_await resume_background();
        try
        {
            ans = Call(req);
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
            Banner(err->code == L"unreachable" || err->code == L"untrusted" ? T[L"The store can't reach the MyDM agent."] : err->message,
                   true);
            pager.Visibility(Visibility::Collapsed);
            co_return;
        }
        JsonObject page = Obj(ans, L"history");
        SYSTEMTIME now{};
        GetLocalTime(&now);
        int64_t today = DayOf(now), day = -1;
        uint32_t shown = 0;
        for (auto const& v : Arr(page, L"items"))
        {
            if (v.ValueType() != JsonValueType::Object)
                continue;
            auto e = v.GetObject();
            SYSTEMTIME at{};
            if (!LocalTime(Str(e, L"at"), at))
                continue;
            if (int64_t d = DayOf(at); d != day)
            {
                day = d;
                auto head = Words(d == today       ? T[L"Today"]
                                  : d == today - 1 ? T[L"Yesterday"]
                                                   : DateText(at, T[L"about.lang"]),
                                  L"MyStrong");
                head.Margin(ThicknessHelper::FromLengths(0, shown == 0 ? 0 : 16, 0, 4));
                Automation::AutomationProperties::SetHeadingLevel(head, Automation::Peers::AutomationHeadingLevel::Level2);
                list.Children().Append(head);
            }
            list.Children().Append(HistoryRow(e, TimeText(at)));
            shown++;
        }
        Reflow(list, Narrowest());
        empty.Text(query.empty() ? T[L"Nothing was installed, updated or removed yet."] : T[L"No apps match."]);
        empty.Visibility(shown == 0 ? Visibility::Visible : Visibility::Collapsed);
        Pager(Num(page, L"total"));
    }

    // One change: the app and what happened to it, and at the right when.
    // What a driver, firmware or Windows update is called; nothing for apps.
    std::wstring StoreWindow::UpdateKind(std::wstring const& kind)
    {
        return kind == L"driver"           ? T[L"Driver update"]
               : kind == L"firmware"       ? T[L"Firmware update"]
               : kind == L"windows_update" ? T[L"Windows update"]
                                           : L"";
    }

    UIElement StoreWindow::HistoryRow(JsonObject const& e, std::wstring const& time)
    {
        std::wstring action = Str(e, L"action"), version = Str(e, L"version"), from = Str(e, L"from_version"), kind = Str(e, L"kind");
        std::wstring line, tone = L"off";
        if (action == L"installed")
        {
            line = Join({ T[L"Installed"], version });
            tone = L"good";
        }
        else if (action == L"updated")
        {
            line = Join({ T[L"Updated"], from.empty() || version.empty() ? version : from + L" → " + version });
            tone = L"good";
        }
        else if (action == L"removed")
            line = Join({ T[L"Removed"], version });
        else if (action == L"failed")
        {
            line = Join({ T.F(L"Failed: {reason}", { { L"reason", Failure(T, e) } }), version });
            tone = L"bad";
        }
        else
            line = version;
        Grid g;
        g.ColumnSpacing(12);
        ColumnDefinition a, b, c;
        a.Width(GridLengthHelper::Auto());
        b.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        c.Width(GridLengthHelper::Auto());
        g.ColumnDefinitions().Append(a);
        g.ColumnDefinitions().Append(b);
        g.ColumnDefinitions().Append(c);
        auto picture = pictures.Get(Str(e, L"id"), Str(e, L"name"), 32);
        picture.VerticalAlignment(VerticalAlignment::Center);
        g.Children().Append(picture);
        StackPanel what;
        what.VerticalAlignment(VerticalAlignment::Center);
        what.Children().Append(Words(Str(e, L"name"), L"MyStrong"));
        what.Children().Append(Words(line, Toned(L"MyState", tone)));
        Grid::SetColumn(what, 1);
        g.Children().Append(what);
        StackPanel when;
        when.VerticalAlignment(VerticalAlignment::Center);
        for (auto const& s : { time, Join({ UpdateKind(kind),
                                            Flag(e, L"required") ? T[L"Managed by your organization"] : L"" }) })
        {
            if (s.empty())
                continue;
            auto t = Words(s, L"MyCaption");
            t.HorizontalAlignment(HorizontalAlignment::Right);
            when.Children().Append(t);
        }
        Grid::SetColumn(when, 2);
        g.Children().Append(when);
        auto card = Card(g, 0);
        card.Padding(ThicknessHelper::FromLengths(12, 8, 12, 8));
        return card;
    }

    UIElement StoreWindow::Draw(Entry const& e)
    {
        switch (view)
        {
        case AppView::Icons:
            return IconCard(e);
        case AppView::List:
            return RowCard(e, false);
        case AppView::Details:
            return RowCard(e, true);
        default:
            return TileCard(e);
        }
    }

    // The picture with the name under it, how it stands, and its button.
    UIElement StoreWindow::IconCard(Entry const& e)
    {
        Grid g;
        g.RowSpacing(8);
        for (int i = 0; i < 4; i++)
        {
            RowDefinition r;
            r.Height(i == 2 ? GridLengthHelper::FromValueAndType(1, GridUnitType::Star) : GridLengthHelper::Auto());
            g.RowDefinitions().Append(r);
        }
        auto picture = pictures.Get(e.picture, e.name, 64);
        picture.HorizontalAlignment(HorizontalAlignment::Center);
        g.Children().Append(picture);
        auto name = Name(e, L"MyStrong", 2, true);
        Grid::SetRow(name, 1);
        g.Children().Append(name);
        for (auto const& c : e.state.Children())
            if (auto t = c.try_as<TextBlock>())
            {
                t.TextAlignment(TextAlignment::Center);
                t.MaxLines(2);
                t.TextTrimming(TextTrimming::CharacterEllipsis);
            }
        Grid::SetRow(e.state, 2);
        g.Children().Append(e.state);
        if (e.action)
        {
            e.action.HorizontalAlignment(HorizontalAlignment::Stretch);
            Grid::SetRow(e.action, 3);
            g.Children().Append(e.action);
        }
        ToolTipService::SetToolTip(g, box_value(Tip(Join({ e.name, e.meta, e.line }), e.about)));
        auto card = Card(g, 12);
        Opens(card, e);
        return card;
    }

    // A row: List has the name with how the app stands in one line under it, Details has columns
    // for that and for who makes it.
    UIElement StoreWindow::RowCard(Entry const& e, bool details)
    {
        Grid g;
        g.ColumnSpacing(12);
        g.MinHeight(32);
        auto column = [&g](double share) {
            ColumnDefinition c;
            c.Width(share > 0 ? GridLengthHelper::FromValueAndType(share, GridUnitType::Star) : GridLengthHelper::Auto());
            g.ColumnDefinitions().Append(c);
        };
        column(0);
        column(details ? 3 : 1);
        if (details)
        {
            column(3);
            column(3);
        }
        column(0);
        auto put = [&g](FrameworkElement const& what, int at) {
            what.VerticalAlignment(VerticalAlignment::Center);
            Grid::SetColumn(what, at);
            g.Children().Append(what);
        };
        auto text = [](std::wstring const& s, std::wstring const& style) {
            auto t = Words(s, style);
            t.TextWrapping(TextWrapping::NoWrap);
            t.TextTrimming(TextTrimming::CharacterEllipsis);
            return t;
        };
        put(pictures.Get(e.picture, e.name, 24), 0);
        auto name = Name(e, details ? L"MyStrong" : L"MyBody", 1, false);
        if (!details)
        {
            // How the app stands is never left out: a failed app would look like an installed one.
            for (auto const& c : e.state.Children())
                if (auto t = c.try_as<TextBlock>())
                {
                    t.TextWrapping(TextWrapping::NoWrap);
                    t.TextTrimming(TextTrimming::CharacterEllipsis);
                }
            StackPanel what;
            what.Children().Append(name);
            what.Children().Append(e.state);
            put(what, 1);
        }
        else
        {
            put(name, 1);
            put(e.state, 2);
            put(text(e.meta, L"MyCaption"), 3);
        }
        // Every row is a grid of its own: room for the longest button of any language keeps the
        // columns of all rows in line.
        Grid last;
        last.MinWidth(details ? 140 : 0);
        if (e.action)
        {
            e.action.HorizontalAlignment(HorizontalAlignment::Right);
            last.Children().Append(e.action);
        }
        put(last, details ? 4 : 2);
        ToolTipService::SetToolTip(g, box_value(Tip(Join({ e.name, e.meta, e.line }), e.about)));
        auto card = Card(g, 0);
        card.Padding(ThicknessHelper::FromLengths(12, 4, 8, 4));
        Opens(card, e);
        return card;
    }

    // A card as the Gallery's: the picture at the left, what the app is beside it, and how it
    // stands with its button along the bottom.
    UIElement StoreWindow::TileCard(Entry const& e)
    {
        StackPanel what;
        what.Spacing(2);
        // Drivers and Windows updates have long names, whose end tells them apart, and no description.
        auto name = Name(e, L"MyStrong", e.about.empty() ? 2 : 1, false);
        what.Children().Append(name);
        if (!e.meta.empty())
            what.Children().Append(Words(e.meta, L"MyCaption"));
        if (!e.about.empty())
        {
            auto d = Words(OneLine(e.about));
            d.MaxLines(2);
            d.TextTrimming(TextTrimming::WordEllipsis);
            what.Children().Append(d);
        }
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
        g.Children().Append(pictures.Get(e.picture, e.name, 48));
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
        e.state.VerticalAlignment(VerticalAlignment::Center);
        bottom.Children().Append(e.state);
        if (e.action)
        {
            e.action.VerticalAlignment(VerticalAlignment::Center);
            Grid::SetColumn(e.action, 1);
            bottom.Children().Append(e.action);
        }
        Grid::SetRow(bottom, 1);
        Grid::SetColumn(bottom, 1);
        g.Children().Append(bottom);
        ToolTipService::SetToolTip(g, box_value(Tip(Join({ e.name, e.meta }), e.about)));
        auto card = Card(g);
        Opens(card, e);
        return card;
    }

    // An app's name as a quiet button: the way into its details for the keyboard and a screen reader.
    Button StoreWindow::Name(Entry const& e, std::wstring const& style, int lines, bool centred)
    {
        auto words = Words(e.name, style);
        words.MaxLines(lines);
        words.TextTrimming(TextTrimming::CharacterEllipsis);
        if (lines == 1)
            words.TextWrapping(TextWrapping::NoWrap);
        Button b;
        b.Content(words);
        b.Background(SolidColorBrush(Colors::Transparent()));
        b.BorderThickness(ThicknessHelper::FromUniformLength(0));
        b.Padding(ThicknessHelper::FromLengths(4, 0, 4, 1));
        b.HorizontalAlignment(centred ? HorizontalAlignment::Center : HorizontalAlignment::Left);
        // The words stay in line with those under them.
        if (!centred)
            b.Margin(ThicknessHelper::FromLengths(-4, 0, 0, 0));
        else
            words.TextAlignment(TextAlignment::Center);
        Automation::AutomationProperties::SetName(b, Join({ e.name, e.line }));
        Automation::AutomationProperties::SetHelpText(b, T[L"Details"]);
        auto app = e.app;
        bool unapproved = e.unapproved;
        b.Click([this, app, unapproved](auto&&, auto&&) { Open(app, unapproved); });
        // Back from the details: the keyboard goes on where it was.
        if (!returnTo.empty() && returnTo == KeyOf(app, unapproved))
            b.Loaded([](winrt::Windows::Foundation::IInspectable const& sender, RoutedEventArgs const&) {
                sender.as<Button>().Focus(FocusState::Programmatic);
            });
        return b;
    }

    void StoreWindow::Opens(Border const& card, Entry const& e)
    {
        auto app = e.app;
        bool unapproved = e.unapproved;
        card.Tapped([this, app, unapproved](winrt::Windows::Foundation::IInspectable const& sender,
                                            Microsoft::UI::Xaml::Input::TappedRoutedEventArgs const& t) {
            // Not a tap on one of the card's buttons.
            auto at = t.OriginalSource().try_as<DependencyObject>();
            for (auto card = sender.try_as<DependencyObject>(); at && at != card; at = VisualTreeHelper::GetParent(at))
                if (at.try_as<Primitives::ButtonBase>())
                    return;
            t.Handled(true);
            Open(app, unapproved);
        });
    }

    void StoreWindow::Open(JsonObject const& app, bool unapproved)
    {
        opened = KeyOf(app, unapproved);
        openedApp = app;
        openedUnapproved = unapproved;
        drawn.clear();
        HideBanner();
        DrawDetails(unapproved ? CatalogEntry(app) : AppEntry(app));
        ShowDetails(true);
        scroll.ChangeView(nullptr, 0.0, nullptr, true);
        // Arrow keys scroll the text, and a screen reader says which app this is.
        // Without a frame around the whole page, which would only say that the page is open.
        scroll.UseSystemFocusVisuals(false);
        scroll.Focus(FocusState::Programmatic);
        Load();
    }

    void StoreWindow::Close()
    {
        returnTo = opened;
        ShowDetails(false);
        Load();
    }

    // The details take the place of the list, and give it back.
    void StoreWindow::ShowDetails(bool on)
    {
        if (!on)
        {
            opened.clear();
            openedApp = nullptr;
            standing = nullptr;
            details.Children().Clear();
        }
        page.Visibility(on ? Visibility::Collapsed : Visibility::Visible);
        details.Visibility(on ? Visibility::Visible : Visibility::Collapsed);
        bar.IsBackButtonVisible(on);
        scroll.IsTabStop(on);
        Automation::AutomationProperties::SetName(scroll, on ? Str(openedApp, L"name") : L"");
    }

    // An app's page, as the Gallery's: the picture beside its name and who makes it, how it stands
    // with its button, the whole description, and the facts under it.
    void StoreWindow::DrawDetails(Entry const& e)
    {
        std::wstring now;
        for (auto const& s : { e.picture, e.name, e.meta, e.about, e.publisher, e.category, e.version, e.website, e.source })
            now += s + L"\x01";
        // Only how it stands moves while it installs: the text keeps its place and its selection.
        Grid foot;
        foot.ColumnSpacing(16);
        ColumnDefinition f0, f1;
        f0.Width(GridLengthHelper::Auto());
        f1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        foot.ColumnDefinitions().Append(f0);
        foot.ColumnDefinitions().Append(f1);
        if (e.action)
        {
            e.action.VerticalAlignment(VerticalAlignment::Center);
            foot.Children().Append(e.action);
        }
        e.state.VerticalAlignment(VerticalAlignment::Center);
        Automation::AutomationProperties::SetLiveSetting(e.state, Automation::Peers::AutomationLiveSetting::Polite);
        Grid::SetColumn(e.state, e.action ? 1 : 0);
        Grid::SetColumnSpan(e.state, e.action ? 1 : 2);
        foot.Children().Append(e.state);
        if (standing && now == drawn)
        {
            standing.Children().Clear();
            standing.Children().Append(foot);
            return;
        }
        drawn = now;
        details.Children().Clear();
        auto readable = [](std::wstring const& s, std::wstring const& style) {
            auto t = Words(s, style);
            t.IsTextSelectionEnabled(true);
            return t;
        };
        Grid top;
        top.ColumnSpacing(24);
        ColumnDefinition t0, t1;
        t0.Width(GridLengthHelper::Auto());
        t1.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        top.ColumnDefinitions().Append(t0);
        top.ColumnDefinitions().Append(t1);
        top.Children().Append(pictures.Get(e.picture, e.name, 96));
        StackPanel what;
        what.Spacing(4);
        auto name = readable(e.name, L"MyTitle");
        Automation::AutomationProperties::SetHeadingLevel(name, Automation::Peers::AutomationHeadingLevel::Level1);
        what.Children().Append(name);
        if (!e.meta.empty())
            what.Children().Append(readable(e.meta, L"MyBodyDim"));
        standing = Grid();
        standing.Margin(ThicknessHelper::FromLengths(0, 8, 0, 0));
        standing.Children().Append(foot);
        what.Children().Append(standing);
        Grid::SetColumn(what, 1);
        top.Children().Append(what);
        details.Children().Append(top);
        if (!e.about.empty())
        {
            StackPanel said;
            said.Spacing(8);
            auto h = Words(T[L"Description"], L"MyStrong");
            Automation::AutomationProperties::SetHeadingLevel(h, Automation::Peers::AutomationHeadingLevel::Level2);
            said.Children().Append(h);
            said.Children().Append(readable(e.about, L"MyBody"));
            details.Children().Append(Card(said));
        }
        Grid facts;
        facts.ColumnSpacing(24);
        facts.RowSpacing(8);
        ColumnDefinition a, b;
        a.Width(GridLengthHelper::Auto());
        b.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        facts.ColumnDefinitions().Append(a);
        facts.ColumnDefinitions().Append(b);
        auto fact = [&](std::wstring const& label, FrameworkElement const& value) {
            RowDefinition r;
            r.Height(GridLengthHelper::Auto());
            facts.RowDefinitions().Append(r);
            int row = static_cast<int>(facts.RowDefinitions().Size()) - 1;
            auto l = Words(label, L"MyBodyDim");
            Grid::SetRow(l, row);
            Grid::SetRow(value, row);
            Grid::SetColumn(value, 1);
            facts.Children().Append(l);
            facts.Children().Append(value);
        };
        for (auto const& [label, value] : { std::pair{ L"Publisher", e.publisher }, std::pair{ L"Category", e.category },
                                            std::pair{ L"Version", e.version }, std::pair{ L"Source", e.source } })
            if (!value.empty())
                fact(T[label], readable(value, L"MyBody"));
        // Only a web page, and only as the person's own click opens it.
        if (e.website.rfind(L"https://", 0) == 0)
        {
            try
            {
                HyperlinkButton link;
                link.NavigateUri(Windows::Foundation::Uri(e.website));
                link.Content(box_value(e.website));
                link.Padding(ThicknessHelper::FromUniformLength(0));
                fact(T[L"Website"], link);
            }
            catch (hresult_error const&)
            {
            }
        }
        if (facts.Children().Size() > 0)
            details.Children().Append(Card(facts));
    }

    // The open app as it is now. It is looked for by its name: the agent has no question for one app.
    fire_and_forget StoreWindow::LoadDetails(int id, bool quiet)
    {
        apartment_context ui;
        bool unapproved = openedUnapproved;
        auto key = opened;
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(unapproved ? L"store_catalog" : L"store_list"));
        req.SetNamedValue(L"query", JsonValue::CreateStringValue(Str(openedApp, L"name")));
        req.SetNamedValue(L"offset", JsonValue::CreateNumberValue(0));
        req.SetNamedValue(L"limit", JsonValue::CreateNumberValue((double)PageSize));
        std::optional<AgentError> err;
        JsonObject ans{ nullptr };
        co_await resume_background();
        try
        {
            ans = Call(req);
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
            // What is shown stays; the list says what is wrong.
            Log(L"agent: " + err->code + L": " + err->message);
            if (quiet && err->code == L"unreachable")
            {
                LookAgain(false);
                co_return;
            }
            if (standing)
                standing.Children().Append(Words(err->code == L"unreachable" || err->code == L"untrusted"
                                                     ? T[L"The store can't reach the MyDM agent."]
                                                     : err->message,
                                                 Toned(L"MyState", L"bad")));
            co_return;
        }
        for (auto const& v : Arr(Obj(ans, unapproved ? L"catalog" : L"store"), unapproved ? L"items" : L"apps"))
        {
            if (v.ValueType() != JsonValueType::Object || KeyOf(v.GetObject(), unapproved) != key)
                continue;
            // The same as before: its button keeps the keyboard.
            if (quiet && !unapproved && v.GetObject().Stringify() == openedApp.Stringify())
            {
                LookAgain(false);
                co_return;
            }
            openedApp = v.GetObject();
            DrawDetails(unapproved ? CatalogEntry(openedApp) : AppEntry(openedApp));
            if (!unapproved)
                LookAgain(Str(openedApp, L"state") == L"installing" && Str(openedApp, L"restart").empty());
            co_return;
        }
        // The app left the store.
        if (!unapproved)
            Close();
    }

    StoreWindow::Entry StoreWindow::AppEntry(JsonObject const& a)
    {
        Entry e;
        e.app = a;
        e.publisher = Str(a, L"publisher");
        e.category = Str(a, L"category") == L"Windows updates" ? T[L"Windows updates"] : Str(a, L"category");
        e.version = Str(a, L"version").empty() ? Str(a, L"installed_version") : Str(a, L"version");
        e.website = Str(a, L"website");
        // The agent answers with the app's category icon when it has none of its own.
        e.picture = Str(a, L"id");
        e.name = Str(a, L"name");
        bool windowsUpdate = Str(a, L"kind") == L"windows_update";
        e.meta = Join({ Str(a, L"publisher"), UpdateKind(Str(a, L"kind")), Str(a, windowsUpdate ? L"version" : L"category") });
        e.about = Str(a, L"description");
        std::wstring state = Str(a, L"state"), v = Str(a, L"version"), inst = Str(a, L"installed_version");
        // Asked for, and the computer has to restart: "finish" or "retry".
        std::wstring restart = Str(a, L"restart");
        bool required = a.GetNamedBoolean(L"required", false);
        std::wstring line;
        std::wstring tone = L"off";
        if (!restart.empty())
        {
            line = restart == L"finish" ? T[L"Restart to finish"] : T[L"Restart to continue"];
            tone = L"attention";
        }
        else if (state == L"installed")
        {
            line = windowsUpdate ? T[L"Installed"]
                                 : T[required ? L"Installed by your organization" : L"Installed"] + (inst.empty() ? L"" : L" · " + inst);
            tone = L"good";
        }
        else if (state == L"update_available")
        {
            line = T.F(L"Installed {installed}, offered {version}", { { L"installed", inst.empty() ? L"?" : inst }, { L"version", v.empty() ? L"?" : v } });
            tone = L"attention";
        }
        else if (state == L"installing")
            line = StepLine(T, Obj(a, L"progress"));
        else if (state == L"failed")
        {
            line = T.F(L"Failed: {reason}", { { L"reason", Failure(T, a) } });
            if (Flag(a, L"retry_waits"))
                line = Join({ line, T[L"Waiting to try again"] });
            tone = L"bad";
        }
        else if (required)
            line = T[L"Waiting to be installed"];
        else
            line = v.empty() ? T[L"Not installed"] : T.F(L"Version {version}", { { L"version", v } });
        e.line = line;
        StackPanel foot = e.state;
        foot.Children().Append(Words(line, Toned(L"MyState", tone)));
        if (state == L"installing" && restart.empty())
        {
            ProgressBar bar;
            bar.Margin(ThicknessHelper::FromLengths(0, 6, 0, 0));
            if (int percent = StepPercent(Obj(a, L"progress")); percent >= 0)
                bar.Value(percent);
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
        if (!restart.empty())
        {
            act = Button();
            act.Content(box_value(T[L"Restart now"]));
            act.Style(Application::Current().Resources().Lookup(box_value(L"AccentButtonStyle")).as<Microsoft::UI::Xaml::Style>());
            act.MinWidth(96);
            Button b = act;
            act.Click([this, b](auto&&, auto&&) { Restart(b); });
        }
        else if (!label.empty())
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
            act.Content(box_value(T[L"step." + StepKind(Obj(a, L"progress")) + L".button"]));
            act.IsEnabled(false);
            act.MinWidth(96);
        }
        e.action = act;
        return e;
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

    // Only on All apps and Updates, and only while the agent counts at least one update that waits
    // for the person: an older agent sends no count, and then there is no button.
    void StoreWindow::ShowUpdateAll(JsonObject const* store)
    {
        int64_t n = store && *store ? Num(*store, L"policy_updates") : 0;
        bool here = !showUnapproved && !showHistory && category.empty() && (filter == L"all" || filter == L"updates");
        if (!here || n < 1)
        {
            updateAll.Visibility(Visibility::Collapsed);
            return;
        }
        updateAll.Content(box_value(T.F(L"Install all updates ({n})", { { L"n", std::to_wstring(n) } })));
        Automation::AutomationProperties::SetName(updateAll, T.F(L"Install all updates ({n})", { { L"n", std::to_wstring(n) } }));
        updateAll.IsEnabled(true);
        updateAll.Visibility(Visibility::Visible);
    }

    // No question first: each of these updates could be asked for with one press already. The
    // agent decides which ones count and asks for each as `install_app` would.
    fire_and_forget StoreWindow::InstallUpdates()
    {
        apartment_context ui;
        updateAll.IsEnabled(false);
        HideBanner();
        JsonObject req;
        req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"install_updates"));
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

    // Restart now: the person says yes first, and once more when somebody else is signed in too.
    fire_and_forget StoreWindow::Restart(Button b)
    {
        apartment_context ui;
        b.IsEnabled(false);
        std::optional<AgentError> err;
        for (bool others : { false, true })
        {
            ContentDialog dlg;
            dlg.Title(box_value(T[L"Restart the computer now?"]));
            dlg.Content(Words(others ? T[L"Somebody else is signed in too and would lose unsaved work. Restart anyway?"]
                                     : T[L"Save your work first. The installation goes on after the restart."]));
            dlg.PrimaryButtonText(T[L"Restart now"]);
            dlg.CloseButtonText(T[L"Cancel"]);
            dlg.DefaultButton(ContentDialogButton::Close);
            dlg.XamlRoot(window.Content().XamlRoot());
            if (co_await dlg.ShowAsync() != ContentDialogResult::Primary)
            {
                b.IsEnabled(true);
                co_return;
            }
            JsonObject req;
            req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"restart_now"));
            req.SetNamedValue(L"others_ok", JsonValue::CreateBooleanValue(others));
            err.reset();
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
            if (!err || err->code != L"others")
                break;
        }
        if (err)
            Banner(T.F(L"Failed: {reason}", { { L"reason", err->message } }), true);
        else
            Banner(T[L"Restarting…"], false);
        Load();
    }

    StoreWindow::Entry StoreWindow::CatalogEntry(JsonObject const& c)
    {
        Entry e;
        e.app = c;
        e.unapproved = true;
        e.publisher = Str(c, L"publisher");
        e.version = Str(c, L"version");
        e.source = Str(c, L"source");
        // The icon that comes with the list, else the picture for the app's kind (older servers: apps).
        JsonObject icon = Obj(c, L"icon");
        std::vector<uint8_t> bytes = icon ? Base64(Str(icon, L"data")) : std::vector<uint8_t>{};
        std::wstring kind = Str(c, L"icon_kind");
        if (bytes.empty())
        {
            e.picture = L"kind:" + (kind.empty() ? std::wstring(L"apps") : kind);
        }
        else
        {
            e.picture = L"catalog:" + Str(c, L"feed_id") + L"/" + Str(c, L"package_id");
            pictures.Put(e.picture, std::move(bytes));
        }
        e.name = Str(c, L"name");
        std::wstring source = Str(c, L"source");
        e.meta = Join({ Str(c, L"publisher"), Str(c, L"version"),
                        source.empty() ? L"" : T.F(L"From {source}", { { L"source", source } }) });
        e.about = Str(c, L"description");
        StackPanel foot = e.state;
        JsonObject r = Obj(c, L"request");
        std::wstring state = r ? Str(r, L"state") : L"";
        if (r)
        {
            std::wstring w = state == L"pending" ? T[L"Requested"]
                             : state == L"approved" ? T[L"Approved, being prepared"]
                             : state == L"denied" ? T[L"Denied"]
                                                  : state;
            e.line = w;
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
        e.action = act;
        return e;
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
