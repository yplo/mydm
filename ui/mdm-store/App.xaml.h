// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
#pragma once
#include "App.xaml.g.h"
#include "StoreWindow.h"
#include "InfoWindow.h"

namespace winrt::MyDMStore::implementation
{
    struct App : AppT<App>
    {
        App();
        void OnLaunched(Microsoft::UI::Xaml::LaunchActivatedEventArgs const&);

    private:
        std::unique_ptr<::MyDMStore::StoreWindow> window;
        std::unique_ptr<::MyDMStore::InfoWindow> info;
    };
}
