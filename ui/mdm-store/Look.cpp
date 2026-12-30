// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The look the App Store and the MyDM window share (see Look.h).
#include "pch.h"
#include "Look.h"
#include <commctrl.h>
#include <shcore.h>
#include <shlwapi.h>
#include <cmath>
#include <winrt/Microsoft.UI.Composition.SystemBackdrops.h>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shcore.lib")
#pragma comment(lib, "shlwapi.lib")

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
        IJsonValue Value(Json const& o, wchar_t const* key, JsonValueType type)
        {
            if (!o || !o.HasKey(key))
                return nullptr;
            auto v = o.GetNamedValue(key);
            return v.ValueType() == type ? v : nullptr;
        }

        // MyDM.Store.rc: the icon for dark and for light surroundings.
        PWSTR IconFor(bool dark)
        {
            return MAKEINTRESOURCEW(dark ? 1 : 2);
        }

        // The MyDM icon for the title bar: the PNG the icon resource holds for this many pixels, so
        // nothing is scaled.
        BitmapImage Mark(bool dark, int px)
        {
            auto self = GetModuleHandleW(nullptr);
            auto group = FindResourceW(self, IconFor(dark), RT_GROUP_ICON);
            auto dir = group ? LoadResource(self, group) : nullptr;
            int id = dir ? LookupIconIdFromDirectoryEx(static_cast<PBYTE>(LockResource(dir)), TRUE, px, px, LR_DEFAULTCOLOR) : 0;
            auto found = id ? FindResourceW(self, MAKEINTRESOURCEW(id), RT_ICON) : nullptr;
            auto held = found ? LoadResource(self, found) : nullptr;
            if (!held)
                return nullptr;
            com_ptr<IStream> mem;
            mem.attach(SHCreateMemStream(static_cast<BYTE const*>(LockResource(held)), SizeofResource(self, found)));
            Windows::Storage::Streams::IRandomAccessStream stream{ nullptr };
            if (!mem || FAILED(CreateRandomAccessStreamOverStream(mem.get(), BSOS_DEFAULT,
                                                                  guid_of<Windows::Storage::Streams::IRandomAccessStream>(),
                                                                  put_abi(stream))))
                return nullptr;
            BitmapImage bmp;
            bmp.SetSource(stream);
            return bmp;
        }

        // The taskbar follows Windows' own mode, which can differ from the apps' one. Windows 10
        // before 1903 has no such choice and a dark taskbar.
        bool TaskbarDark()
        {
            DWORD light = 0, size = sizeof(light);
            RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                         L"SystemUsesLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &size);
            return light == 0;
        }

        // The window's icon for the taskbar and Alt+Tab, each in the size this screen shows.
        void SetIcons(HWND h)
        {
            for (auto [which, metric] : { std::pair{ ICON_BIG, SM_CXICON }, std::pair{ ICON_SMALL, SM_CXSMICON } })
            {
                int px = GetSystemMetricsForDpi(metric, GetDpiForWindow(h));
                HANDLE icon = LoadImageW(GetModuleHandleW(nullptr), IconFor(TaskbarDark()), IMAGE_ICON, px, px, 0);
                if (!icon)
                    continue;
                if (auto old = SendMessageW(h, WM_SETICON, which, reinterpret_cast<LPARAM>(icon)))
                    DestroyIcon(reinterpret_cast<HICON>(old));
            }
        }

        LRESULT CALLBACK FollowMode(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR)
        {
            if (m == WM_SETTINGCHANGE && l && wcscmp(reinterpret_cast<wchar_t const*>(l), L"ImmersiveColorSet") == 0)
                SetIcons(h);
            if (m == WM_NCDESTROY)
                RemoveWindowSubclass(h, FollowMode, id);
            return DefSubclassProc(h, m, w, l);
        }
    }

    std::wstring Str(Json const& o, wchar_t const* key)
    {
        auto v = Value(o, key, JsonValueType::String);
        return v ? std::wstring(v.GetString()) : std::wstring();
    }

    int64_t Num(Json const& o, wchar_t const* key)
    {
        auto v = Value(o, key, JsonValueType::Number);
        return v ? static_cast<int64_t>(v.GetNumber()) : 0;
    }

    bool Flag(Json const& o, wchar_t const* key)
    {
        auto v = Value(o, key, JsonValueType::Boolean);
        return v && v.GetBoolean();
    }

    Json Obj(Json const& o, wchar_t const* key)
    {
        auto v = Value(o, key, JsonValueType::Object);
        return v ? v.GetObject() : nullptr;
    }

    JsonArray Arr(Json const& o, wchar_t const* key)
    {
        auto v = Value(o, key, JsonValueType::Array);
        return v ? v.GetArray() : JsonArray();
    }

    Style Look(std::wstring const& style)
    {
        return Application::Current().Resources().Lookup(box_value(hstring(style))).as<Style>();
    }

    TextBlock Words(std::wstring const& text, std::wstring const& style)
    {
        TextBlock t;
        t.Style(Look(style));
        t.Text(text);
        t.TextWrapping(TextWrapping::Wrap);
        return t;
    }

    std::wstring Toned(std::wstring const& kind, std::wstring const& tone)
    {
        bool known = tone == L"good" || tone == L"attention" || tone == L"bad" || tone == L"busy";
        return kind + L"-" + (known ? tone : L"off");
    }

    FontIcon Icon(std::wstring const& name, double size)
    {
        static std::map<std::wstring, wchar_t const*> const glyphs{
            { L"status", L"\uE930" },  { L"gear", L"\uE713" },        { L"sync", L"\uE895" },
            { L"info", L"\uE946" },    { L"clock", L"\uE823" },       { L"warning", L"\uE7BA" },
            { L"server", L"\uE753" },  { L"device", L"\uE977" },      { L"policy", L"\uE8A5" },
            { L"tag", L"\uE8EC" },     { L"phone", L"\uE717" },       { L"mail", L"\uE715" },
            { L"web", L"\uE774" },     { L"app", L"\uE71D" },         { L"certificate", L"\uEB95" },
            { L"shield", L"\uEA18" },  { L"lock", L"\uE72E" },        { L"update", L"\uE896" },
            { L"network", L"\uE701" }, { L"picture", L"\uE8B9" },     { L"person", L"\uE77B" },
            { L"terminal", L"\uE756" },{ L"storage", L"\uEDA2" },     { L"bookmark", L"\uE8A4" },
            { L"game", L"\uE7FC" },    { L"code", L"\uE943" },
            // The store's own.
            { L"done", L"\uE73E" },    { L"folder", L"\uE8B7" },      { L"question", L"\uE897" },
            { L"refresh", L"\uE72C" }, { L"history", L"\uE81C" },
        };
        auto it = glyphs.find(name);
        if (it == glyphs.end())
            return nullptr;
        FontIcon i;
        i.Glyph(it->second);
        i.FontSize(size);
        return i;
    }

    Border Card(UIElement const& child, double padding)
    {
        Border card;
        card.Style(Look(L"MyCard"));
        card.Padding(ThicknessHelper::FromUniformLength(padding));
        card.Child(child);
        return card;
    }

    Frame MakeFrame(Window const& window, std::wstring const& title, int kind, int width, int height, double wide)
    {
        Frame f;
        auto app = window.AppWindow();
        window.Title(title);
        HWND h = GetWindowFromWindowId(app.Id());
        UINT dpi = h ? GetDpiForWindow(h) : 96;
        if (h)
        {
            SetIcons(h);
            SetWindowSubclass(h, FollowMode, 1, 0);
        }
        app.Resize({ MulDiv(width, dpi, 96), MulDiv(height, dpi, 96) });
        MarkWindow(window, kind);

        RowDefinition top, rest;
        top.Height(GridLengthHelper::Auto());
        rest.Height(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
        f.root.RowDefinitions().Append(top);
        f.root.RowDefinitions().Append(rest);
        // Windows 11 shows the desktop's colour through Mica; Windows 10 gets the plain base colour.
        if (Microsoft::UI::Composition::SystemBackdrops::MicaController::IsSupported())
            window.SystemBackdrop(MicaBackdrop());
        else
            f.root.Style(Look(L"MySolidPage"));

        f.bar.Title(title);
        // Not the bar's own IconSource, which is always 16 pixels (owner, 25 Dec 2026: bigger).
        Image mark;
        mark.Width(24);
        mark.Height(24);
        mark.Margin(ThicknessHelper::FromLengths(8, 0, 12, 0));
        auto show = [mark, px = MulDiv(24, dpi, 96)](FrameworkElement const& root) {
            mark.Source(Mark(root.ActualTheme() == ElementTheme::Dark, px));
        };
        show(f.root);
        f.root.ActualThemeChanged([show](FrameworkElement const& root, auto&&) { show(root); });
        f.bar.LeftHeader(mark);
        f.bar.IsPaneToggleButtonVisible(true);
        f.bar.MinHeight(48);
        f.root.Children().Append(f.bar);
        window.ExtendsContentIntoTitleBar(true);
        window.SetTitleBar(f.bar);
        // Room for the search box; the buttons at the right follow Windows' light or dark mode.
        app.TitleBar().PreferredHeightOption(Windowing::TitleBarHeightOption::Tall);
        app.TitleBar().PreferredTheme(Windowing::TitleBarTheme::UseDefaultAppMode);

        auto nav = f.nav;
        nav.IsBackButtonVisible(NavigationViewBackButtonVisible::Collapsed);
        nav.IsPaneToggleButtonVisible(false);
        nav.IsSettingsVisible(false);
        nav.ExpandedModeThresholdWidth(wide);
        nav.CompactModeThresholdWidth(480);
        nav.OpenPaneLength(248);
        f.bar.PaneToggleRequested([nav](auto&&, auto&&) { nav.IsPaneOpen(!nav.IsPaneOpen()); });
        Grid::SetRow(nav, 1);
        f.root.Children().Append(nav);
        window.Content(f.root);
        return f;
    }

    namespace
    {
        struct ViewKind
        {
            AppView view;
            wchar_t const *id, *glyph;
            double width;
        };
        constexpr ViewKind Views[]{
            { AppView::Icons, L"icons", L"\uE8A9", 150 },
            { AppView::Tiles, L"tiles", L"\uECA5", 340 },
            { AppView::List, L"list", L"\uE8FD", 300 },
            { AppView::Details, L"details", L"\uEA37", 0 },
        };

        ViewKind const& Kind(AppView view)
        {
            for (auto const& k : Views)
                if (k.view == view)
                    return k;
            return Views[1];
        }

        FontIcon ViewIcon(AppView view)
        {
            FontIcon i;
            i.Glyph(Kind(view).glyph);
            i.FontSize(16);
            return i;
        }

        fire_and_forget KeepView(std::wstring args)
        {
            co_await resume_background();
            RunTray(args);
        }
    }

    Controls::Button Checker::Button(std::wstring const& of, bool accent)
    {
        label = of;
        button = Controls::Button();
        if (accent)
            button.Style(Look(L"AccentButtonStyle"));
        icon = Icon(L"refresh");
        ring = ProgressRing();
        ring.Width(16);
        ring.Height(16);
        ring.MinWidth(16);
        ring.MinHeight(16);
        // On an accent button its own colour can't be seen.
        if (accent)
            ring.Foreground(button.Foreground());
        words = TextBlock();
        StackPanel all;
        all.Orientation(Orientation::Horizontal);
        all.Spacing(8);
        all.Children().Append(icon);
        all.Children().Append(ring);
        all.Children().Append(words);
        button.Content(all);
        button.VerticalAlignment(VerticalAlignment::Center);
        button.Click([this](auto&&, auto&&) { Start(); });
        Show();
        return button;
    }

    TextBlock Checker::Line()
    {
        line = Words(L"", L"MyBodyDim");
        line.TextWrapping(TextWrapping::Wrap);
        line.VerticalAlignment(VerticalAlignment::Center);
        Automation::AutomationProperties::SetLiveSetting(line, Automation::Peers::AutomationLiveSetting::Polite);
        Show();
        return line;
    }

    void Checker::Show()
    {
        if (button)
        {
            // With animations turned off in Windows the button's word and the line say it alone.
            bool turns = running && Windows::UI::ViewManagement::UISettings().AnimationsEnabled();
            ring.IsActive(turns);
            ring.Visibility(turns ? Visibility::Visible : Visibility::Collapsed);
            icon.Visibility(turns ? Visibility::Collapsed : Visibility::Visible);
            auto const& w = running && !word.empty() ? word : label;
            words.Text(w);
            Automation::AutomationProperties::SetName(button, w);
            button.IsEnabled(!running);
        }
        if (line)
        {
            if (std::wstring_view(line.Text()) != text)
            {
                line.Text(text);
                if (auto peer = Automation::Peers::FrameworkElementAutomationPeer::CreatePeerForElement(line); peer && !text.empty())
                    peer.RaiseAutomationEvent(Automation::Peers::AutomationEvents::LiveRegionChanged);
            }
            line.Style(Look(bad ? L"MyBody" : L"MyBodyDim"));
            line.Visibility(text.empty() ? Visibility::Collapsed : Visibility::Visible);
        }
    }

    void Checker::Take(std::string const& json)
    {
        JsonObject o{ nullptr };
        if (!JsonObject::TryParse(FromUtf8(json), o))
            return;
        auto state = Str(o, L"state");
        if (state.empty())
            return;
        text = Str(o, L"text");
        word = Str(o, L"button");
        bad = state == L"failed" || state == L"refused";
        Show();
    }

    fire_and_forget Checker::Start()
    {
        if (running)
            co_return;
        running = true;
        bad = false;
        text.clear();
        focused = button && button.FocusState() != FocusState::Unfocused;
        if (hide)
            hide.Stop();
        Show();
        apartment_context ui;
        auto queue = Dispatching::DispatcherQueue::GetForCurrentThread();
        co_await resume_background();
        std::string last;
        FollowTray(L"--check", [&](std::string const& l) {
            last = l;
            // One that comes after the end would bring the busy text back.
            queue.TryEnqueue([this, l] {
                if (running)
                    Take(l);
            });
        });
        co_await ui;
        running = false;
        Take(last);
        Show();
        // Off, the button lost the keyboard to its neighbour.
        if (focused && button)
            button.Focus(FocusState::Programmatic);
        if (!hide)
        {
            hide = DispatcherTimer();
            hide.Interval(std::chrono::seconds(10));
            hide.Tick([this](auto&&, auto&&) {
                hide.Stop();
                text.clear();
                Show();
            });
        }
        // Why it failed stays until the next try.
        if (!bad)
            hide.Start();
        if (over)
            over(text, bad);
    }

    AppView ViewOf(std::wstring const& id, AppView otherwise)
    {
        for (auto const& k : Views)
            if (id == k.id)
                return k.view;
        return otherwise;
    }

    double CardWidth(AppView view)
    {
        return Kind(view).width;
    }

    namespace
    {
        // The menu of a View button. It takes one pick only: after a pick with the mouse its entries
        // light up but ignore clicks (Windows App SDK; UI Automation doesn't show it), so a new menu
        // goes under the button once this one has closed. Nothing here holds the button, which owns
        // the menu.
        MenuFlyout ViewMenu(DropDownButton const& button, std::wstring const& label, std::vector<ViewOption> const& options,
                            AppView now, std::wstring const& place, std::function<void(AppView)> const& chosen)
        {
            MenuFlyout menu;
            menu.Placement(Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
            auto picked = std::make_shared<std::optional<AppView>>();
            for (auto const& o : options)
            {
                RadioMenuFlyoutItem item;
                item.Text(o.label);
                item.GroupName(place);
                item.Icon(ViewIcon(o.view));
                item.IsChecked(o.view == now);
                item.Click([weak = make_weak(button), label, text = o.label, view = o.view, place, chosen, picked](auto&&, auto&&) {
                    if (auto button = weak.get())
                    {
                        button.Content().as<StackPanel>().Children().SetAt(0, ViewIcon(view));
                        Automation::AutomationProperties::SetName(button, label + L": " + text);
                    }
                    *picked = view;
                    KeepView(L"--view " + place + L"=" + Kind(view).id);
                    chosen(view);
                });
                menu.Items().Append(item);
            }
            menu.Closed([weak = make_weak(button), label, options, place, chosen, picked](auto&&, auto&&) {
                auto button = weak.get();
                if (button && *picked)
                    button.Flyout(ViewMenu(button, label, options, **picked, place, chosen));
            });
            return menu;
        }
    }

    DropDownButton ViewButton(std::wstring const& label, std::vector<ViewOption> const& options, AppView now,
                              std::wstring const& place, std::function<void(AppView)> chosen)
    {
        DropDownButton button;
        StackPanel words;
        words.Orientation(Orientation::Horizontal);
        words.Spacing(8);
        words.Children().Append(ViewIcon(now));
        words.Children().Append(Words(label));
        button.Content(words);
        button.VerticalAlignment(VerticalAlignment::Center);
        std::wstring name = label;
        for (auto const& o : options)
            if (o.view == now)
                name += L": " + o.label;
        Automation::AutomationProperties::SetName(button, name);
        button.Flyout(ViewMenu(button, label, options, now, place, chosen));
        return button;
    }

    void Reflow(Grid const& list, double cardWidth)
    {
        double gap = list.ColumnSpacing();
        int columns = cardWidth <= 0 ? 1 : (std::max)(1, static_cast<int>((list.ActualWidth() + gap) / (cardWidth + gap)));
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

    FrameworkElement Pictures::Get(std::wstring const& id, std::wstring const& name, double size)
    {
        Border tile;
        tile.Style(Look(L"MyTile"));
        auto t = Words(name.empty() ? L"?" : std::wstring(1, static_cast<wchar_t>(towupper(name[0]))), L"MyStrong");
        t.HorizontalAlignment(HorizontalAlignment::Center);
        t.VerticalAlignment(VerticalAlignment::Center);
        tile.Child(t);
        Grid host;
        host.Width(size);
        host.Height(size);
        host.VerticalAlignment(VerticalAlignment::Top);
        host.Children().Append(tile);
        std::erase_if(shown, [](Shown const& s) { return !s.host.get(); });
        shown.push_back({ make_weak(host), id, size });
        host.Loaded([this](winrt::Windows::Foundation::IInspectable const& sender, RoutedEventArgs const&) {
            auto root = sender.as<Grid>().XamlRoot();
            if (!root)
                return;
            if (!watching)
            {
                watching = true;
                root.Changed([this](XamlRoot const& r, XamlRootChangedEventArgs const&) { Scaled(r); });
            }
            Scaled(root);
        });
        Fill(host, id, size);
        return host;
    }

    void Pictures::Put(std::wstring const& id, std::vector<uint8_t> data)
    {
        files.insert_or_assign(id, std::move(data));
    }

    double Pictures::Scale(Grid const& host)
    {
        auto root = host.XamlRoot();
        return root ? root.RasterizationScale() : scale;
    }

    // Pictures already there are drawn again for another scaling; one still on its way sees it itself.
    void Pictures::Scaled(XamlRoot const& root)
    {
        if (root.RasterizationScale() == scale)
            return;
        scale = root.RasterizationScale();
        held.clear();
        for (auto const& s : std::vector<Shown>(shown))
            if (auto host = s.host.get(); host && files.contains(s.id))
                Fill(host, s.id, s.size);
    }

    fire_and_forget Pictures::Fill(Grid host, std::wstring id, double size)
    {
        apartment_context ui;
        std::vector<uint8_t> data;
        if (auto it = files.find(id); it != files.end())
        {
            data = it->second;
        }
        else
        {
            Json req;
            req.SetNamedValue(L"op", JsonValue::CreateStringValue(L"store_icon"));
            req.SetNamedValue(L"id", JsonValue::CreateStringValue(id));
            co_await resume_background();
            bool answered = false;
            {
                // The agent serves only a few connections per person at a time and drops the rest, so
                // a full page asks for its pictures a few at a time.
                static std::counting_semaphore<3> turns{ 3 };
                turns.acquire();
                for (int i = 0; i < 6 && !answered; i++)
                {
                    try
                    {
                        if (i > 0)
                            Sleep(300);
                        data = Base64(Str(Obj(Call(req), L"icon"), L"data"));
                        answered = true;
                    }
                    catch (AgentError const& e)
                    {
                        answered = e.code != L"unreachable" && e.code != L"bad";
                    }
                    catch (hresult_error const&)
                    {
                        answered = true;
                    }
                }
                turns.release();
            }
            co_await ui;
            if (answered)
                files.insert_or_assign(id, data);
        }
        if (data.empty())
            co_return;
        // Again when the scaling changed while the picture was made.
        for (int px = 0; px != static_cast<int>(std::lround(size * Scale(host)));)
        {
            // Scaled once, to exactly these pixels. Not DecodePixelType::Logical: that takes every
            // screen for one at 100 %, and Windows then stretches the small picture.
            px = static_cast<int>(std::lround(size * Scale(host)));
            auto key = id + L"@" + std::to_wstring(px);
            BitmapImage bmp{ nullptr };
            if (auto it = held.find(key); it != held.end())
            {
                bmp = it->second;
            }
            else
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
                    bmp.DecodePixelType(DecodePixelType::Physical);
                    bmp.DecodePixelWidth(px);
                    co_await bmp.SetSourceAsync(ms);
                }
                catch (hresult_error const&)
                {
                    bmp = nullptr;
                }
                held.insert_or_assign(key, bmp);
            }
            if (!bmp)
                co_return;
            Image img;
            img.Source(bmp);
            img.Width(size);
            img.Height(size);
            img.Stretch(Stretch::Uniform);
            host.Children().Clear();
            host.Children().Append(img);
        }
    }
}
