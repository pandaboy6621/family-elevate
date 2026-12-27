// CI test harness for FamilyElevateCP.dll. It plays the part of the Windows UAC prompt: loads the
// provider, fills in the tile, presses Submit, waits for the decision and checks the credential the
// tile hands back. Works only when HKLM\SOFTWARE\FamilyElevate\CpTestMode = 1 (set by the test).
//
//   fecptest.exe gate <dll> <result.json>
//       Which usage scenarios the provider accepts (only CPUS_CREDUI may be), and whether the tile
//       selects and submits itself when the prompt opens (unattended mode).
//   fecptest.exe flow <dll> <result.json> <reason> <expected-admin-password> <timeout-seconds>
//       The whole request: run it as the requesting (standard) user. The expected password is only
//       compared with what the tile hands Windows.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <unknwn.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <stdio.h>
#include <string>

static const CLSID CLSID_FamilyElevateCP = {0x9a504cc6, 0xb067, 0x4022, {0xae, 0xb4, 0xfb, 0x4a, 0x87, 0xe0, 0x67, 0x98}};
enum { FI_REASON = 3, FI_STATUS = 5 };

static std::string Utf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

struct Json {
    std::string body;
    void Raw(const char* k, const std::string& v) {
        if (!body.empty()) body += ",";
        body += "\"" + std::string(k) + "\":" + v;
    }
    void Str(const char* k, const std::wstring& w) {
        std::string in = Utf8(w), out = "\"";
        for (unsigned char c : in) {
            if (c == '"' || c == '\\') { out += '\\'; out += (char)c; }
            else if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); out += b; }
            else out += (char)c;
        }
        Raw(k, out + "\"");
    }
    void Num(const char* k, long long v) { Raw(k, std::to_string(v)); }
    void Hr(const char* k, HRESULT hr) { char b[16]; sprintf_s(b, "\"0x%08lx\"", (unsigned long)hr); Raw(k, b); }
    void Bool(const char* k, bool v) { Raw(k, v ? "true" : "false"); }
    bool Save(const wchar_t* path) {
        FILE* f = nullptr;
        if (_wfopen_s(&f, path, L"wb") || !f) return false;
        std::string all = "{" + body + "}";
        fwrite(all.data(), 1, all.size(), f);
        fclose(f);
        return true;
    }
};

class ProviderEvents : public ICredentialProviderEvents {
public:
    HANDLE changed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderEvents)) { *ppv = this; return S_OK; }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP CredentialsChanged(UINT_PTR) override { SetEvent(changed); return S_OK; }
};

class CredEvents : public ICredentialProviderCredentialEvents {
public:
    std::wstring status;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderCredentialEvents)) { *ppv = this; return S_OK; }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP SetFieldState(ICredentialProviderCredential*, DWORD, CREDENTIAL_PROVIDER_FIELD_STATE) override { return S_OK; }
    IFACEMETHODIMP SetFieldInteractiveState(ICredentialProviderCredential*, DWORD, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE) override { return S_OK; }
    IFACEMETHODIMP SetFieldString(ICredentialProviderCredential*, DWORD id, LPCWSTR v) override {
        if (id == FI_STATUS) status = v ? v : L"";
        return S_OK;
    }
    IFACEMETHODIMP SetFieldCheckbox(ICredentialProviderCredential*, DWORD, BOOL, LPCWSTR) override { return S_OK; }
    IFACEMETHODIMP SetFieldBitmap(ICredentialProviderCredential*, DWORD, HBITMAP) override { return S_OK; }
    IFACEMETHODIMP SetFieldComboBoxSelectedItem(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
    IFACEMETHODIMP DeleteFieldComboBoxItem(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
    IFACEMETHODIMP AppendFieldComboBoxItem(ICredentialProviderCredential*, DWORD, LPCWSTR) override { return S_OK; }
    IFACEMETHODIMP SetFieldSubmitButton(ICredentialProviderCredential*, DWORD, DWORD) override { return S_OK; }
    IFACEMETHODIMP OnCreatingWindow(HWND* h) override { *h = nullptr; return S_OK; }
};

typedef HRESULT(STDAPICALLTYPE* GetClassObjectFn)(REFCLSID, REFIID, void**);

static HRESULT CreateProvider(const wchar_t* dll, ICredentialProvider** out) {
    *out = nullptr;
    HMODULE m = LoadLibraryW(dll);
    if (!m) return HRESULT_FROM_WIN32(GetLastError());
    auto get = reinterpret_cast<GetClassObjectFn>(GetProcAddress(m, "DllGetClassObject"));
    if (!get) return HRESULT_FROM_WIN32(GetLastError());
    IClassFactory* f = nullptr;
    HRESULT hr = get(CLSID_FamilyElevateCP, __uuidof(IClassFactory), reinterpret_cast<void**>(&f));
    if (FAILED(hr)) return hr;
    hr = f->CreateInstance(nullptr, __uuidof(ICredentialProvider), reinterpret_cast<void**>(out));
    f->Release();
    return hr;
}

struct Ser {
    HRESULT hr = E_FAIL;
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE resp = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION cs = {};
    std::wstring text;
};

static Ser Serialize(ICredentialProviderCredential* c) {
    Ser s;
    PWSTR text = nullptr;
    CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
    s.hr = c->GetSerialization(&s.resp, &s.cs, &text, &icon);
    if (text) { s.text = text; CoTaskMemFree(text); }
    return s;
}

static int Gate(const wchar_t* dll, const wchar_t* result) {
    Json j;
    const struct { const char* name; CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus; } all[] = {
        {"logon", CPUS_LOGON}, {"unlock", CPUS_UNLOCK_WORKSTATION}, {"change_password", CPUS_CHANGE_PASSWORD}, {"credui", CPUS_CREDUI}};
    for (auto& a : all) {
        ICredentialProvider* p = nullptr;
        HRESULT hr = CreateProvider(dll, &p);
        if (SUCCEEDED(hr)) {
            hr = p->SetUsageScenario(a.cpus, 0);
            if (SUCCEEDED(hr)) {
                DWORD count = 0, def = 0;
                BOOL autoLogon = FALSE;
                p->GetCredentialCount(&count, &def, &autoLogon);
                j.Bool("autologon", autoLogon && def == 0);
            }
            p->Release();
        }
        j.Hr(a.name, hr);
    }
    return j.Save(result) ? 0 : 2;
}

static int Flow(const wchar_t* dll, const wchar_t* result, const wchar_t* reason, const wchar_t* password, DWORD timeoutSec) {
    Json j;
    ProviderEvents pe;
    CredEvents ce;
    ICredentialProvider* p = nullptr;
    HRESULT hr = CreateProvider(dll, &p);
    if (SUCCEEDED(hr)) hr = p->SetUsageScenario(CPUS_CREDUI, 0);
    j.Hr("usage", hr);
    if (FAILED(hr)) return j.Save(result) ? 0 : 2;
    p->Advise(&pe, 7);

    DWORD count = 0, def = 0;
    BOOL autoLogon = FALSE;
    p->GetCredentialCount(&count, &def, &autoLogon);
    j.Num("count", count);
    ICredentialProviderCredential* c = nullptr;
    if (count != 1 || FAILED(p->GetCredentialAt(0, &c))) return j.Save(result) ? 0 : 2;
    c->Advise(&ce);
    BOOL sel = FALSE;
    c->SetSelected(&sel);

    // The real request.
    c->SetStringValue(FI_REASON, reason);
    Ser sub = Serialize(c);
    j.Hr("submit_hr", sub.hr);
    j.Num("submit_resp", sub.resp);
    j.Str("submit_text", sub.text);
    j.Str("status_waiting", ce.status);
    j.Hr("edit_while_waiting", c->SetStringValue(FI_REASON, L"changed while waiting"));
    Ser again = Serialize(c);
    j.Num("again_resp", again.resp);
    j.Str("again_text", again.text);

    DWORD start = GetTickCount();
    bool changed = WaitForSingleObject(pe.changed, timeoutSec * 1000) == WAIT_OBJECT_0;
    j.Bool("changed", changed);
    j.Num("waited_ms", (long long)(GetTickCount() - start));
    p->GetCredentialCount(&count, &def, &autoLogon);
    j.Num("count_after", count);
    j.Num("default_after", (long long)(LONG)def);
    j.Bool("autologon_after", autoLogon != FALSE);
    j.Str("status_after", ce.status);

    if (autoLogon) {
        c->SetSelected(&sel);
        j.Bool("selected_autologon", sel != FALSE);
        Ser fin = Serialize(c);
        j.Hr("final_hr", fin.hr);
        j.Num("final_resp", fin.resp);
        j.Bool("final_clsid", fin.cs.clsidCredentialProvider == CLSID_FamilyElevateCP);
        Ser second = Serialize(c);
        j.Num("second_resp", second.resp);
        if (second.cs.rgbSerialization) CoTaskMemFree(second.cs.rgbSerialization);
        if (fin.resp == CPGSR_RETURN_CREDENTIAL_FINISHED && fin.cs.cbSerialization >= sizeof(KERB_INTERACTIVE_UNLOCK_LOGON)) {
            BYTE* b = fin.cs.rgbSerialization;
            auto* k = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(b);
            auto str = [&](const UNICODE_STRING& u) {
                size_t off = reinterpret_cast<size_t>(u.Buffer);
                if (off + u.Length > fin.cs.cbSerialization) return std::wstring(L"<out of range>");
                return std::wstring(reinterpret_cast<wchar_t*>(b + off), u.Length / sizeof(wchar_t));
            };
            std::wstring dom = str(k->Logon.LogonDomainName), user = str(k->Logon.UserName), pass = str(k->Logon.Password);
            j.Num("message_type", k->Logon.MessageType);
            j.Str("user", user);
            j.Str("domain", dom);
            j.Bool("password_matches", pass == password);
            HANDLE tok = nullptr;
            bool ok = LogonUserW(user.c_str(), dom.c_str(), pass.c_str(), LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok) != FALSE;
            j.Bool("logon_ok", ok);
            if (ok) {
                // An administrator's sign-in token lists Administrators (deny-only until elevated).
                BYTE admins[SECURITY_MAX_SID_SIZE];
                DWORD cb = sizeof(admins);
                CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &cb);
                DWORD need = 0;
                GetTokenInformation(tok, TokenGroups, nullptr, 0, &need);
                std::string buf(need, '\0');
                bool admin = false;
                if (GetTokenInformation(tok, TokenGroups, &buf[0], need, &need)) {
                    auto* g = reinterpret_cast<TOKEN_GROUPS*>(&buf[0]);
                    for (DWORD i = 0; i < g->GroupCount; i++)
                        if (EqualSid(g->Groups[i].Sid, admins)) admin = true;
                }
                j.Bool("token_has_admins", admin);
                CloseHandle(tok);
            }
            SecureZeroMemory(b, fin.cs.cbSerialization);
            CoTaskMemFree(b);
        }
    }
    c->UnAdvise();
    c->Release();
    p->UnAdvise();
    p->Release();
    return j.Save(result) ? 0 : 2;
}

int wmain(int argc, wchar_t** argv) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (argc == 4 && wcscmp(argv[1], L"gate") == 0) return Gate(argv[2], argv[3]);
    if (argc == 7 && wcscmp(argv[1], L"flow") == 0) return Flow(argv[2], argv[3], argv[4], argv[5], (DWORD)_wtoi(argv[6]));
    fwprintf(stderr, L"usage: fecptest gate <dll> <result> | flow <dll> <result> <reason> <expected-admin-password> <timeout-seconds>\n");
    return 1;
}
