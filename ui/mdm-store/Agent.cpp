// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Client of the agent's local pipe (agent_local@1, mdm_core::local): one JSON object per line each
// way. Only the store's requests are sent: store_list, store_history, store_icon, install_app,
// install_updates, restart_now, store_catalog and store_request. The pipe server must run in
// session 0 (the agent service), as mdm-ui-core checks for the tray, so another user's program can't pose as it.
#include "pch.h"
#include "Agent.h"

using namespace winrt;
using namespace Windows::Data::Json;

namespace MyDMStore
{
    namespace
    {
        std::string Utf8(std::wstring const& w)
        {
            if (w.empty())
                return {};
            int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
            std::string s(n, '\0');
            WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
            return s;
        }

        std::wstring Wide(std::string const& s)
        {
            if (s.empty())
                return {};
            int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
            std::wstring w(n, L'\0');
            MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
            return w;
        }

        std::wstring Env(wchar_t const* name)
        {
            wchar_t buf[512];
            DWORD n = GetEnvironmentVariableW(name, buf, 512);
            return (n > 0 && n < 512) ? std::wstring(buf, n) : std::wstring();
        }

        struct Handle
        {
            HANDLE h = INVALID_HANDLE_VALUE;
            ~Handle()
            {
                if (h != INVALID_HANDLE_VALUE && h != nullptr)
                    CloseHandle(h);
            }
        };

        [[noreturn]] void Fail(wchar_t const* code, std::wstring const& message)
        {
            throw AgentError{ code, message };
        }
    }

    JsonObject Call(JsonObject req)
    {
        // MDM_AGENT_SOCKET: another pipe (tests and lab runs only; then the server isn't checked).
        std::wstring name = Env(L"MDM_AGENT_SOCKET");
        bool test = !name.empty();
        if (!test)
            name = L"\\\\.\\pipe\\MyDM.Agent";
        Handle p;
        for (int i = 0; i < 10; i++)
        {
            p.h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                              SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
            if (p.h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY)
                break;
            WaitNamedPipeW(name.c_str(), 1000);
        }
        if (p.h == INVALID_HANDLE_VALUE)
            Fail(L"unreachable", L"The MyDM agent isn't running.");
        if (!test)
        {
            // The pipe's own record of the server's session: ProcessIdToSessionId would need to open
            // the SYSTEM process, which a user without elevation may not (as in mdm-ui-core).
            ULONG session = 1;
            if (!GetNamedPipeServerSessionId(p.h, &session) || session != 0)
                Fail(L"untrusted", L"The pipe isn't served by the MyDM agent service.");
        }
        req.SetNamedValue(L"v", JsonValue::CreateNumberValue(1));
        std::string line = Utf8(std::wstring(req.Stringify())) + "\n";
        DWORD done = 0;
        if (!WriteFile(p.h, line.data(), (DWORD)line.size(), &done, nullptr))
            Fail(L"unreachable", L"Writing to the agent failed.");
        std::string answer;
        char buf[16384];
        for (;;)
        {
            DWORD got = 0;
            if (!ReadFile(p.h, buf, sizeof(buf), &got, nullptr) || got == 0)
            {
                if (GetLastError() != ERROR_MORE_DATA || got == 0)
                    break;
            }
            answer.append(buf, got);
            if (!answer.empty() && answer.back() == '\n')
                break;
            if (answer.size() > 16 * 1024 * 1024)
                break;
        }
        JsonObject r{ nullptr };
        if (!JsonObject::TryParse(Wide(answer), r))
            Fail(L"bad", L"The agent's answer is not valid.");
        if (r.HasKey(L"error") && r.GetNamedValue(L"error").ValueType() == JsonValueType::Object)
        {
            auto e = r.GetNamedObject(L"error");
            Fail(std::wstring(e.GetNamedString(L"code", L"error")).c_str(),
                 std::wstring(e.GetNamedString(L"message", L"?")));
        }
        return r;
    }

    namespace
    {
    // Runs the tray; `more` gets what it prints, as it comes.
    void ReadTray(std::wstring const& args, std::function<void(char const*, size_t)> const& more)
    {
        wchar_t exe[MAX_PATH];
        DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring dir(exe, n);
        // <agent dir>\store\MyDM.Store.exe -> <agent dir>\mydm-tray.exe
        for (int i = 0; i < 2; i++)
            dir = dir.substr(0, dir.find_last_of(L'\\'));
        std::wstring tray = dir + L"\\mydm-tray.exe";
        if (GetFileAttributesW(tray.c_str()) == INVALID_FILE_ATTRIBUTES)
            return;
        SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
        HANDLE rd = nullptr, wr = nullptr;
        if (!CreatePipe(&rd, &wr, &sa, 0))
            return;
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si{ sizeof(si) };
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wr;
        si.hStdError = wr;
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + tray + L"\" " + args;
        BOOL started = CreateProcessW(tray.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                      nullptr, nullptr, &si, &pi);
        CloseHandle(wr);
        if (!started)
        {
            CloseHandle(rd);
            return;
        }
        char buf[8192];
        DWORD got = 0;
        while (ReadFile(rd, buf, sizeof(buf), &got, nullptr) && got > 0)
            more(buf, got);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(rd);
    }
    }

    std::string RunTray(std::wstring const& args)
    {
        std::string out;
        ReadTray(args, [&](char const* data, size_t n) { out.append(data, n); });
        return out;
    }

    void FollowTray(std::wstring const& args, std::function<void(std::string const&)> const& line)
    {
        std::string rest;
        ReadTray(args, [&](char const* data, size_t n) {
            rest.append(data, n);
            for (size_t at; (at = rest.find('\n')) != std::string::npos; rest.erase(0, at + 1))
                line(rest.substr(0, at));
        });
    }

    std::wstring FromUtf8(std::string const& s)
    {
        return Wide(s);
    }

    void Text::Load()
    {
        std::string out = RunTray(L"--store-strings");
        JsonObject o{ nullptr };
        if (!JsonObject::TryParse(Wide(out), o))
            return;
        for (auto const& kv : o)
            if (kv.Value().ValueType() == JsonValueType::String)
                words[std::wstring(kv.Key())] = std::wstring(kv.Value().GetString());
    }

    std::wstring Text::operator[](std::wstring const& english) const
    {
        auto it = words.find(english);
        return it == words.end() ? english : it->second;
    }

    std::wstring Text::F(std::wstring const& english,
                         std::initializer_list<std::pair<std::wstring, std::wstring>> vars) const
    {
        std::wstring s = (*this)[english];
        for (auto const& [k, v] : vars)
        {
            std::wstring key = L"{" + k + L"}";
            for (size_t at = s.find(key); at != std::wstring::npos; at = s.find(key, at + v.size()))
                s.replace(at, key.size(), v);
        }
        return s;
    }

    std::vector<uint8_t> Base64(std::wstring const& s)
    {
        DWORD n = 0;
        if (!CryptStringToBinaryW(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, nullptr, &n, nullptr, nullptr))
            return {};
        std::vector<uint8_t> out(n);
        if (!CryptStringToBinaryW(s.c_str(), (DWORD)s.size(), CRYPT_STRING_BASE64, out.data(), &n, nullptr, nullptr))
            return {};
        out.resize(n);
        return out;
    }

    void Log(std::wstring const& line)
    {
        wchar_t tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        std::wstring path = std::wstring(tmp) + L"mydm-store.log";
        HANDLE f = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE)
            return;
        std::string s = Utf8(line) + "\r\n";
        DWORD w = 0;
        WriteFile(f, s.data(), (DWORD)s.size(), &w, nullptr);
        CloseHandle(f);
    }

    void MarkWindow(winrt::Microsoft::UI::Xaml::Window const& w, int kind)
    {
        HWND h = winrt::Microsoft::UI::GetWindowFromWindowId(w.AppWindow().Id());
        if (h)
            SetPropW(h, L"MyDM.Kind", reinterpret_cast<HANDLE>(static_cast<intptr_t>(kind)));
    }

    void ActivateExisting(int kind)
    {
        HWND w = FindWindowW(L"WinUIDesktopWin32WindowClass", nullptr);
        for (; w; w = FindWindowExW(nullptr, w, L"WinUIDesktopWin32WindowClass", nullptr))
        {
            DWORD pid = 0;
            GetWindowThreadProcessId(w, &pid);
            wchar_t path[MAX_PATH];
            DWORD n = MAX_PATH;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!h)
                continue;
            bool ours = QueryFullProcessImageNameW(h, 0, path, &n) &&
                        std::wstring(path, n).ends_with(L"\\MyDM.Store.exe") &&
                        GetPropW(w, L"MyDM.Kind") == reinterpret_cast<HANDLE>(static_cast<intptr_t>(kind));
            CloseHandle(h);
            if (ours)
            {
                ShowWindow(w, SW_RESTORE);
                SetForegroundWindow(w);
                return;
            }
        }
    }
}
