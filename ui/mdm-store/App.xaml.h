// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
#pragma once
#include "App.xaml.g.h"
#include "StoreWindow.h"

namespace winrt::MyDMStore::implementation
{
    struct App : AppT<App>
    {
        App();
        void OnLaunched(Microsoft::UI::Xaml::LaunchActivatedEventArgs const&);

    private:
        std::unique_ptr<::MyDMStore::StoreWindow> window;
    };
}
