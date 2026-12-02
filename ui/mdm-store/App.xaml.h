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
