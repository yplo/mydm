// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the App Store and the MyDM window share so they look like one product, after Microsoft's
// WinUI 3 Gallery: the frame (Mica, title bar in the content, navigation on the left), the text and
// card styles of App.xaml, app pictures and the JSON readers.
#pragma once
#include "Agent.h"

namespace MyDMStore
{
    using Json = winrt::Windows::Data::Json::JsonObject;

    // Readers that take what is there: a missing or wrongly typed member reads as empty.
    std::wstring Str(Json const& o, wchar_t const* key);
    int64_t Num(Json const& o, wchar_t const* key);
    bool Flag(Json const& o, wchar_t const* key);
    Json Obj(Json const& o, wchar_t const* key);
    winrt::Windows::Data::Json::JsonArray Arr(Json const& o, wchar_t const* key);

    // `text` in one of App.xaml's styles: MyTitle, MySubtitle, MyStrong, MyBody, MyBodyDim,
    // MyCaption, MyState-<tone>.
    winrt::Microsoft::UI::Xaml::Controls::TextBlock Words(std::wstring const& text, std::wstring const& style = L"MyBody");
    winrt::Microsoft::UI::Xaml::Style Look(std::wstring const& style);
    // A text's or icon's style for a tone (good, attention, bad, busy, off); others read as off.
    std::wstring Toned(std::wstring const& kind, std::wstring const& tone);

    // An icon of Windows' icon font by its name in mdm_ui_core::info ICONS, or one of the store's
    // own; null for a name this version doesn't know.
    winrt::Microsoft::UI::Xaml::Controls::FontIcon Icon(std::wstring const& name, double size = 16);

    // A bordered card around `child`.
    winrt::Microsoft::UI::Xaml::Controls::Border Card(winrt::Microsoft::UI::Xaml::UIElement const& child, double padding = 16);

    // How a list of apps is shown, as File Explorer's View menu has it (mdm_ui_core::view).
    enum class AppView { Icons, Tiles, List, Details };
    AppView ViewOf(std::wstring const& id, AppView otherwise);
    // The narrowest a card gets in a view before one less fits beside another; 0: one per row.
    double CardWidth(AppView view);

    struct ViewOption
    {
        AppView view;
        std::wstring label;
    };
    // The View button with its menu. `chosen` runs with the person's choice, which is also kept
    // for them under `place` (`mydm-tray --view`).
    winrt::Microsoft::UI::Xaml::Controls::DropDownButton ViewButton(std::wstring const& label, std::vector<ViewOption> const& options,
                                                                    AppView now, std::wstring const& place,
                                                                    std::function<void(AppView)> chosen);

    // **Refresh** and **Sync now**: a button that asks the agent for a check for changes and a line
    // that says how it goes, both as `mydm-tray --check` tells it (mdm_ui_core::refresh). The
    // button is off while the check runs, a ring turns on it, and a good result goes away after a
    // while. The window may build both anew at any time: they come back as things stand.
    class Checker
    {
    public:
        // Runs after the check, with the result's text and whether the person should act on it.
        std::function<void(std::wstring const& text, bool bad)> over;

        winrt::Microsoft::UI::Xaml::Controls::Button Button(std::wstring const& label, bool accent);
        winrt::Microsoft::UI::Xaml::Controls::TextBlock Line();
        winrt::fire_and_forget Start();

    private:
        void Show();
        void Take(std::string const& json);

        std::wstring label, word, text;
        bool running = false, bad = false, focused = false;
        winrt::Microsoft::UI::Xaml::Controls::Button button{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock words{ nullptr }, line{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::FontIcon icon{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ProgressRing ring{ nullptr };
        winrt::Microsoft::UI::Xaml::DispatcherTimer hide{ nullptr };
    };

    // Places the cards of `list` beside each other, as many as fit at `cardWidth`, all of a row
    // equally high.
    void Reflow(winrt::Microsoft::UI::Xaml::Controls::Grid const& list, double cardWidth);

    // The window's frame. The caller fills `nav` and sets its content.
    struct Frame
    {
        winrt::Microsoft::UI::Xaml::Controls::Grid root;
        winrt::Microsoft::UI::Xaml::Controls::TitleBar bar;
        winrt::Microsoft::UI::Xaml::Controls::NavigationView nav;
    };
    // `width` and `height` are at 100 % scaling; `wide` is the width from which the navigation
    // shows its words beside the icons.
    Frame MakeFrame(winrt::Microsoft::UI::Xaml::Window const& window, std::wstring const& title, int kind, int width,
                    int height, double wide);

    // The pictures of apps as the agent has them (`store_icon`), read once per window and scaled for
    // the pixels of the screen, again when its scaling changes.
    class Pictures
    {
    public:
        // The picture for `id`; until it is there, and with an older agent, the first letter.
        winrt::Microsoft::UI::Xaml::FrameworkElement Get(std::wstring const& id, std::wstring const& name, double size);
        // A picture that came with a list: `Get` shows it without asking the agent.
        void Put(std::wstring const& id, std::vector<uint8_t> data);

    private:
        winrt::fire_and_forget Fill(winrt::Microsoft::UI::Xaml::Controls::Grid host, std::wstring id, double size);
        // The scaling (1.0 = 100 %) `host` is shown with, or the last one known before it is shown.
        double Scale(winrt::Microsoft::UI::Xaml::Controls::Grid const& host);
        void Scaled(winrt::Microsoft::UI::Xaml::XamlRoot const& root);

        struct Shown
        {
            winrt::weak_ref<winrt::Microsoft::UI::Xaml::Controls::Grid> host;
            std::wstring id;
            double size;
        };
        std::vector<Shown> shown;
        double scale = GetDpiForSystem() / 96.0;
        bool watching = false;
        // By app: the file as the agent has it, empty when there is none.
        std::map<std::wstring, std::vector<uint8_t>> files;
        // By app and width in pixels.
        std::map<std::wstring, winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage> held;
    };
}
