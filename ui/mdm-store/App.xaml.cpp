// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// MyDM App Store (WinUI 3, C++/WinRT): entry point and application object. The window is
// StoreWindow; the agent client is Agent.
#include "pch.h"
#include "App.xaml.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;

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
        window = std::make_unique<::MyDMStore::StoreWindow>();
        window->Activate();
    }
}

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    // One store per user session: a second start brings the first one forward.
    HANDLE one = CreateMutexW(nullptr, TRUE, L"Local\\MyDM.Store");
    if (one && GetLastError() == ERROR_ALREADY_EXISTS)
    {
        ::MyDMStore::ActivateExisting();
        return 0;
    }
    winrt::init_apartment(winrt::apartment_type::single_threaded);
    Application::Start([](auto&&) { winrt::make<winrt::MyDMStore::implementation::App>(); });
    return 0;
}
