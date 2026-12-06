// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// MyDM App Store (WinUI 3, C++/WinRT): entry point and application object. The window is
// StoreWindow, or with `--info [tab]` the MyDM window InfoWindow; the agent client is Agent.
#include "pch.h"
#include "App.xaml.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;

std::optional<std::wstring> InfoTab();

namespace winrt::MyDMStore::implementation
{
    App::App()
    {
        // A failure is written to %TEMP%\mydm-store.log (support can ask for it), not fatal.
        UnhandledException([](IInspectable const&, UnhandledExceptionEventArgs const& e) {
            ::MyDMStore::Log(std::wstring(L"unhandled: ") + std::wstring(e.Message()));
            e.Handled(true);
        });
    }

    void App::OnLaunched(LaunchActivatedEventArgs const&)
    {
        if (auto tab = InfoTab())
        {
            info = std::make_unique<::MyDMStore::InfoWindow>(*tab);
            info->Activate();
            return;
        }
        window = std::make_unique<::MyDMStore::StoreWindow>();
        window->Activate();
    }
}

// `--info [tab]`: the MyDM window (InfoWindow) instead of the store.
std::optional<std::wstring> InfoTab()
{
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::optional<std::wstring> tab;
    for (int i = 1; i < argc; i++)
        if (std::wstring(argv[i]) == L"--info")
            tab = i + 1 < argc ? std::wstring(argv[i + 1]) : std::wstring(L"status");
    LocalFree(argv);
    return tab;
}

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    // One store and one MyDM window per user session: a second start brings the first forward.
    bool info = InfoTab().has_value();
    HANDLE one = CreateMutexW(nullptr, TRUE, info ? L"Local\\MyDM.Info" : L"Local\\MyDM.Store");
    if (one && GetLastError() == ERROR_ALREADY_EXISTS)
    {
        ::MyDMStore::ActivateExisting(info ? ::MyDMStore::InfoKind : ::MyDMStore::StoreKind);
        return 0;
    }
    winrt::init_apartment(winrt::apartment_type::single_threaded);
    Application::Start([](auto&&) { winrt::make<winrt::MyDMStore::implementation::App>(); });
    return 0;
}
