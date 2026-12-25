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

    // The pictures of apps as the agent has them (`store_icon`), read once per window.
    class Pictures
    {
    public:
        // The picture for `id`; until it is there, and with an older agent, the first letter.
        winrt::Microsoft::UI::Xaml::FrameworkElement Get(std::wstring const& id, std::wstring const& name, double size);

    private:
        winrt::fire_and_forget Fill(winrt::Microsoft::UI::Xaml::Controls::Grid host, std::wstring id, double size);
        std::map<std::wstring, winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage> held;
    };
}
