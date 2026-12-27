// Family Elevate credential provider: a "Request admin approval" tile on the Windows UAC
// credential prompt (the one a standard user sees when a program needs administrator rights).
//
// Flow: the user may type a reason, then presses Submit. The tile writes a one-action request
// ("once") into the agent's queue *as that user* (so the agent's file-owner check is exactly the
// same as for the Start Menu window) and waits. When the agent has verified the passkey approval
// it marks the request approved_once; the tile then hands Windows the PC's own admin account
// (stored by the installer, DPAPI machine scope, readable only by SYSTEM and Administrators),
// which finishes this one UAC prompt. Nobody is added to Administrators; the user never types or
// sees a password.
//
// Unattended mode (HKLM\SOFTWARE\FamilyElevate\UnattendedMode = 1, see unattended-mode.ps1): the
// tile selects itself and sends the request once as soon as the prompt opens, without anyone
// pressing Submit. Everything after that, the passkey approval included, is the same.
//
// Safety limits:
//   - Only the CPUS_CREDUI scenario, and only inside consent.exe (the UAC prompt). The Windows
//     sign-in and lock screens, and other programs' password prompts, never show this tile.
//   - Off when HKLM\SOFTWARE\FamilyElevate\DisableUacTile = 1, when the agent isn't installed,
//     or when no admin account is stored.
//   - The stored password is read only after approval, for the request this tile sent, and is
//     wiped from memory once handed to Windows.
//   - Test mode (fecptest.exe, HKLM\SOFTWARE\FamilyElevate\CpTestMode = 1) uses the test
//     process's own identity instead of the session user's, and may read the account from
//     CpTestCredFile; it is for CI only.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <unknwn.h>
#include <initguid.h>  // defines the CPFG_* field GUIDs (shlguid.h) used below
#include <shlguid.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <wtsapi32.h>
#include <wincrypt.h>
#include <sddl.h>
#include <strsafe.h>
#include <time.h>
#include <new>
#include <string>

// {9A504CC6-B067-4022-AEB4-FB4A87E06798}
static const CLSID CLSID_FamilyElevateCP = {0x9a504cc6, 0xb067, 0x4022, {0xae, 0xb4, 0xfb, 0x4a, 0x87, 0xe0, 0x67, 0x98}};

static HMODULE g_hinst = nullptr;
static LONG g_cRef = 0;
static bool g_testMode = false;
static void DllAddRef() { InterlockedIncrement(&g_cRef); }
static void DllRelease() { InterlockedDecrement(&g_cRef); }

#define FE_NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)

// ─────────────────────────────────────────────────────────────── small helpers

static HRESULT CoStrDup(PCWSTR src, PWSTR* out) {
    *out = nullptr;
    size_t n = wcslen(src ? src : L"") + 1;
    PWSTR p = static_cast<PWSTR>(CoTaskMemAlloc(n * sizeof(wchar_t)));
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, src ? src : L"", n * sizeof(wchar_t));
    *out = p;
    return S_OK;
}

static void Wipe(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    s.clear();
}

static DWORD RegDword(PCWSTR name) {
    DWORD v = 0, cb = sizeof(v);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\FamilyElevate", name, RRF_RT_REG_DWORD, nullptr, &v, &cb) != ERROR_SUCCESS) return 0;
    return v;
}

static std::wstring Env(PCWSTR name, PCWSTR fallback) {
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(name, buf, MAX_PATH);
    return (n > 0 && n < MAX_PATH) ? std::wstring(buf) : std::wstring(fallback);
}

static std::wstring DataRoot() { return Env(L"ProgramData", L"C:\\ProgramData") + L"\\FamilyElevate"; }

static std::wstring RegString(PCWSTR name) {
    wchar_t buf[MAX_PATH];
    DWORD cb = sizeof(buf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\FamilyElevate", name, RRF_RT_REG_SZ, nullptr, buf, &cb) != ERROR_SUCCESS) return L"";
    return buf;
}

static std::wstring UacAccountFile() {
    if (g_testMode) {
        std::wstring t = RegString(L"CpTestCredFile");
        if (!t.empty()) return t;
    }
    return DataRoot() + L"\\uac-account.bin";
}

static bool FileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_ACCESS_DENIED;
    return (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

struct AdminAccount {
    std::wstring domain, user, password;
    ~AdminAccount() { Wipe(password); }
};

/** The PC's admin account stored by the installer ("COMPUTER\nuser\npassword", UTF-16, DPAPI machine scope). */
static bool LoadAdminAccount(AdminAccount& a) {
    HANDLE h = CreateFileW(UacAccountFile().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BYTE buf[4096];
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &n, nullptr);
    CloseHandle(h);
    if (!ok || n == 0 || n == sizeof(buf)) return false;
    static const char kEntropy[] = "FamilyElevate UAC account v1";
    DATA_BLOB in = {n, buf}, ent = {(DWORD)(sizeof(kEntropy) - 1), (BYTE*)kEntropy}, out = {};
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    std::wstring all(reinterpret_cast<wchar_t*>(out.pbData), out.cbData / sizeof(wchar_t));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    size_t a1 = all.find(L'\n'), a2 = a1 == std::wstring::npos ? a1 : all.find(L'\n', a1 + 1);
    bool good = a2 != std::wstring::npos && a1 > 0 && a2 > a1 + 1;
    if (good) {
        a.domain = all.substr(0, a1);
        a.user = all.substr(a1 + 1, a2 - a1 - 1);
        a.password = all.substr(a2 + 1);
    }
    Wipe(all);
    return good;
}

/** Whether the agent's folder is there. A standard user (test mode) may not read its attributes: access denied means it exists. */
static bool IsDir(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_ACCESS_DENIED;
    return (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

/** Only the UAC prompt (and the CI test harness in test mode) may use this tile. */
static bool HostAllowed() {
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    PCWSTR name = wcsrchr(path, L'\\');
    name = name ? name + 1 : path;
    if (_wcsicmp(name, L"consent.exe") == 0) return true;
    if (_wcsicmp(name, L"fecptest.exe") == 0 && RegDword(L"CpTestMode") == 1) {
        g_testMode = true;
        return true;
    }
    return false;
}

static std::string Utf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::string JsonString(const std::wstring& w) {
    std::string in = Utf8(w), out = "\"";
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    StringCchPrintfA(b, 8, "\\u%04x", c);
                    out += b;
                } else {
                    out += (char)c;
                }
        }
    }
    return out + "\"";
}

static std::wstring Trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n"), b = s.find_last_not_of(L" \t\r\n");
    return a == std::wstring::npos ? L"" : s.substr(a, b - a + 1);
}

// ─────────────────────────────────────────────────────────────── who is asking

struct Requester {
    HANDLE token = nullptr;   // primary token of the user in this session
    std::wstring sid, user, domain;
    ~Requester() { if (token) CloseHandle(token); }
};

static bool GetRequester(Requester& r) {
    if (g_testMode) {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_ASSIGN_PRIMARY, &r.token)) return false;
    } else {
        DWORD session = 0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return false;
        if (!WTSQueryUserToken(session, &r.token)) return false;
    }
    BYTE buf[256];
    DWORD cb = 0;
    if (!GetTokenInformation(r.token, TokenUser, buf, sizeof(buf), &cb)) return false;
    PSID sid = reinterpret_cast<TOKEN_USER*>(buf)->User.Sid;
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(sid, &s)) return false;
    r.sid = s;
    LocalFree(s);
    wchar_t name[257], dom[257];
    DWORD cn = 257, cd = 257;
    SID_NAME_USE use;
    if (!LookupAccountSidW(nullptr, sid, name, &cn, dom, &cd, &use)) return false;
    r.user = name;
    r.domain = dom;
    return true;
}

// ─────────────────────────────────────────────────────────────── the agent's files

static std::wstring NewRef() {
    GUID g;
    CoCreateGuid(&g);
    wchar_t b[64];
    StringCchPrintfW(b, 64, L"%08lx-%04hx-%04hx-%02x%02x-%02x%02x%02x%02x%02x%02x", g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1],
                     g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return b;
}

/** Writes the queue file as the requesting user, exactly like the Start Menu window does. */
static bool WriteRequest(const Requester& r, const std::wstring& reason, std::wstring& ref, long long& created) {
    ref = NewRef();
    created = (long long)_time64(nullptr);
    std::string json = "{\"client_ref\":" + JsonString(ref) + ",\"user_sid\":" + JsonString(r.sid) +
                       ",\"windows_user\":" + JsonString(r.domain + L"\\" + r.user) + ",\"reason\":" + JsonString(reason) +
                       ",\"minutes\":1,\"once\":true,\"created_utc\":" + std::to_string(created) + "}";
    std::wstring path = DataRoot() + L"\\queue\\" + ref + L".json";
    bool impersonating = false;
    if (!g_testMode) {
        if (!ImpersonateLoggedOnUser(r.token)) return false;
        impersonating = true;
    }
    bool ok = false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        ok = WriteFile(h, json.data(), (DWORD)json.size(), &written, nullptr) && written == json.size();
        CloseHandle(h);
    }
    if (impersonating) RevertToSelf();
    return ok;
}

/** The agent's "state" for a request, or "" if there's no status file yet. */
static std::string ReadState(const std::wstring& ref) {
    std::wstring path = DataRoot() + L"\\status\\" + ref + L".json";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    char buf[8192];
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &n, nullptr);
    CloseHandle(h);
    if (!ok) return "";
    buf[n] = '\0';
    const char* p = strstr(buf, "\"state\"");
    if (!p) return "";
    p = strchr(p + 7, ':');
    if (!p) return "";
    p = strchr(p, '"');
    if (!p) return "";
    const char* e = strchr(++p, '"');
    if (!e || e - p > 32) return "";
    return std::string(p, e - p);
}

// ─────────────────────────────────────────────────────────────── handing Windows the credential

static HRESULT PackLogon(const std::wstring& domain, const std::wstring& user, const std::wstring& pass, BYTE** out, DWORD* cbOut) {
    *out = nullptr;
    *cbOut = 0;
    const USHORT cbD = (USHORT)(domain.size() * sizeof(wchar_t)), cbU = (USHORT)(user.size() * sizeof(wchar_t)),
                 cbP = (USHORT)(pass.size() * sizeof(wchar_t));
    const DWORD cb = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + cbD + cbU + cbP;
    BYTE* p = static_cast<BYTE*>(CoTaskMemAlloc(cb));
    if (!p) return E_OUTOFMEMORY;
    ZeroMemory(p, cb);
    auto* k = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(p);
    k->Logon.MessageType = KerbInteractiveLogon;
    // Strings follow the structure; their Buffer fields hold offsets from the start.
    BYTE* cur = p + sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    auto put = [&](UNICODE_STRING& us, const std::wstring& s, USHORT n) {
        us.Length = us.MaximumLength = n;
        us.Buffer = reinterpret_cast<PWSTR>(cur - p);
        if (n) memcpy(cur, s.data(), n);
        cur += n;
    };
    put(k->Logon.LogonDomainName, domain, cbD);
    put(k->Logon.UserName, user, cbU);
    put(k->Logon.Password, pass, cbP);
    *out = p;
    *cbOut = cb;
    return S_OK;
}

static HRESULT NegotiatePackage(ULONG* pkg) {
    HANDLE lsa = nullptr;
    NTSTATUS s = LsaConnectUntrusted(&lsa);
    if (!FE_NT_SUCCESS(s)) return HRESULT_FROM_NT(s);
    LSA_STRING name;
    name.Buffer = const_cast<PCHAR>("Negotiate");
    name.Length = 9;
    name.MaximumLength = 10;
    s = LsaLookupAuthenticationPackage(lsa, &name, pkg);
    LsaDeregisterLogonProcess(lsa);
    return FE_NT_SUCCESS(s) ? S_OK : HRESULT_FROM_NT(s);
}

static HBITMAP TileBitmap() {
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 128;
    bi.bmiHeader.biHeight = -128;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(nullptr, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp || !bits) return bmp;
    DWORD* px = static_cast<DWORD*>(bits);
    for (int y = 0; y < 128; y++)
        for (int x = 0; x < 128; x++) {
            // A blue square with a lighter shield-shaped centre.
            int dx = x - 64, dy = y - 60;
            bool shield = (y > 30 && y < 100 && dx * dx < (100 - y) * (100 - y) / 3 + 400 && dy < 40);
            px[y * 128 + x] = shield ? 0xFF7AA7F0 : 0xFF1F5FBF;
        }
    return bmp;
}

// ─────────────────────────────────────────────────────────────── fields

enum FieldId { FI_TILEIMAGE, FI_LABEL, FI_INFO, FI_REASON, FI_SUBMIT, FI_STATUS, FI_NUM };

struct FieldDef {
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    PCWSTR label;
    CREDENTIAL_PROVIDER_FIELD_STATE state;
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE interactive;
};

static const FieldDef kFields[FI_NUM] = {
    {CPFT_TILE_IMAGE, L"Image", CPFS_DISPLAY_IN_BOTH, CPFIS_NONE},
    {CPFT_LARGE_TEXT, L"Request admin approval", CPFS_DISPLAY_IN_BOTH, CPFIS_NONE},
    {CPFT_SMALL_TEXT, L"Info", CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE},
    {CPFT_EDIT_TEXT, L"Reason (optional)", CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED},
    {CPFT_SUBMIT_BUTTON, L"Submit", CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE},
    {CPFT_SMALL_TEXT, L"Status", CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE},
};

enum Phase { PH_IDLE = 0, PH_WAITING = 1, PH_APPROVED = 2, PH_FAILED = 3 };

class Provider;

// ─────────────────────────────────────────────────────────────── the tile

class Credential : public ICredentialProviderCredential {
public:
    explicit Credential(Provider* p) : _provider(p) { DllAddRef(); }

    void Init(const std::wstring& user, const std::wstring& domain, bool unattended) {
        _user = user;
        _domain = domain;
        _text[FI_LABEL] = kFields[FI_LABEL].label;
        _text[FI_INFO] = L"Signed in as " + domain + L"\\" + user +
                         (unattended ? L". Unattended mode: this prompt asks your family admin by itself. Once approved on their phone, it continues." :
                         L". Press Submit to ask your family admin, who approves it on their phone. Then this window continues by itself.");
        _text[FI_STATUS] = L"";
    }
    void Detach() { _provider = nullptr; }

    // Called on the UI thread by the provider when the watcher reports a result.
    void OnApproved() {
        _approved = true;
        Status(L"Approved. Finishing...");
    }
    void OnFailed(const std::wstring& why) {
        _waiting = false;
        Status(why);
        Interactive(true);
    }
    bool Waiting() const { return _waiting; }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG c = InterlockedDecrement(&_cRef);
        if (!c) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        *ppv = nullptr;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderCredential)) {
            *ppv = static_cast<ICredentialProviderCredential*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* e) override {
        if (_events) _events->Release();
        _events = e;
        if (_events) _events->AddRef();
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override {
        if (_events) _events->Release();
        _events = nullptr;
        return S_OK;
    }
    IFACEMETHODIMP SetSelected(BOOL* autoLogon) override;
    IFACEMETHODIMP SetDeselected() override { return S_OK; }
    IFACEMETHODIMP GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE* s, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* i) override {
        if (id >= FI_NUM || !s || !i) return E_INVALIDARG;
        *s = kFields[id].state;
        *i = kFields[id].interactive;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD id, PWSTR* out) override {
        if (id >= FI_NUM || !out) return E_INVALIDARG;
        if (id == FI_SUBMIT) return CoStrDup(kFields[FI_SUBMIT].label, out);
        if (id == FI_REASON) return CoStrDup(_reason.c_str(), out);
        return CoStrDup(_text[id].c_str(), out);
    }
    IFACEMETHODIMP GetBitmapValue(DWORD id, HBITMAP* out) override {
        if (id != FI_TILEIMAGE || !out) return E_INVALIDARG;
        *out = TileBitmap();
        return *out ? S_OK : HRESULT_FROM_WIN32(GetLastError());
    }
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_INVALIDARG; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD id, DWORD* adjacent) override {
        if (id != FI_SUBMIT || !adjacent) return E_INVALIDARG;
        *adjacent = FI_REASON;
        return S_OK;
    }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_INVALIDARG; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_INVALIDARG; }
    IFACEMETHODIMP SetStringValue(DWORD id, PCWSTR v) override {
        if (_waiting) return E_UNEXPECTED;
        if (id == FI_REASON) {
            _reason = v ? v : L"";
            if (_reason.size() > 500) _reason.resize(500);
            return S_OK;
        }
        return E_INVALIDARG;
    }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_INVALIDARG; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_INVALIDARG; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_INVALIDARG; }

    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* resp, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* cs,
                                    PWSTR* statusText, CREDENTIAL_PROVIDER_STATUS_ICON* icon) override;

    IFACEMETHODIMP ReportResult(NTSTATUS, NTSTATUS, PWSTR* statusText, CREDENTIAL_PROVIDER_STATUS_ICON* icon) override {
        *statusText = nullptr;
        *icon = CPSI_NONE;
        return S_OK;
    }

private:
    ~Credential() {
        if (_events) _events->Release();
        DllRelease();
    }
    void Status(const std::wstring& s) {
        _text[FI_STATUS] = s;
        if (_events) _events->SetFieldString(this, FI_STATUS, s.c_str());
    }
    void Interactive(bool on) {
        if (!_events) return;
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE st = on ? CPFIS_NONE : CPFIS_DISABLED;
        _events->SetFieldInteractiveState(this, FI_REASON, st);
    }

    LONG _cRef = 1;
    Provider* _provider;
    ICredentialProviderCredentialEvents* _events = nullptr;
    std::wstring _text[FI_NUM];
    std::wstring _reason, _user, _domain;
    bool _waiting = false, _approved = false;
};

// ─────────────────────────────────────────────────────────────── the provider

class Provider : public ICredentialProvider {
public:
    Provider() {
        DllAddRef();
        InitializeCriticalSection(&_cs);
        _stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG c = InterlockedDecrement(&_cRef);
        if (!c) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        *ppv = nullptr;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProvider)) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        if (cpus != CPUS_CREDUI) return E_NOTIMPL;
        if (!HostAllowed()) return E_NOTIMPL;
        if (RegDword(L"DisableUacTile") == 1) return E_NOTIMPL;
        if (!IsDir(DataRoot() + L"\\queue")) return E_NOTIMPL;  // agent not installed
        if (!FileExists(UacAccountFile())) return E_NOTIMPL;    // no admin account to finish as
        Requester r;
        if (!GetRequester(r)) return E_NOTIMPL;
        if (_cred) return S_OK;
        _cred = new (std::nothrow) Credential(this);
        if (!_cred) return E_OUTOFMEMORY;
        _auto = RegDword(L"UnattendedMode") == 1;
        _cred->Init(r.user, r.domain, _auto);
        return S_OK;
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override { return E_NOTIMPL; }
    IFACEMETHODIMP Advise(ICredentialProviderEvents* e, UINT_PTR ctx) override {
        EnterCriticalSection(&_cs);
        if (_events) _events->Release();
        _events = e;
        if (_events) _events->AddRef();
        _ctx = ctx;
        LeaveCriticalSection(&_cs);
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override {
        StopWatch();
        EnterCriticalSection(&_cs);
        if (_events) _events->Release();
        _events = nullptr;
        LeaveCriticalSection(&_cs);
        return S_OK;
    }
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* n) override {
        *n = FI_NUM;
        return S_OK;
    }
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD i, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** out) override {
        if (i >= FI_NUM || !out) return E_INVALIDARG;
        *out = nullptr;
        auto* d = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!d) return E_OUTOFMEMORY;
        ZeroMemory(d, sizeof(*d));
        d->dwFieldID = i;
        d->cpft = kFields[i].type;
        if (i == FI_TILEIMAGE) d->guidFieldType = CPFG_CREDENTIAL_PROVIDER_LOGO;
        if (i == FI_LABEL) d->guidFieldType = CPFG_CREDENTIAL_PROVIDER_LABEL;
        HRESULT hr = CoStrDup(kFields[i].label, &d->pszLabel);
        if (FAILED(hr)) {
            CoTaskMemFree(d);
            return hr;
        }
        *out = d;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialCount(DWORD* count, DWORD* def, BOOL* autoLogon) override {
        *count = _cred ? 1 : 0;
        *def = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *autoLogon = FALSE;
        if (!_cred) return S_OK;
        EnterCriticalSection(&_cs);
        Phase ph = _phase;
        std::wstring why = _why;
        if (ph == PH_FAILED) _phase = PH_IDLE;
        LeaveCriticalSection(&_cs);
        if (ph == PH_APPROVED) {
            _cred->OnApproved();
            *def = 0;
            *autoLogon = TRUE;
        } else if (ph == PH_FAILED) {
            _cred->OnFailed(why);
        } else if (AutoDue()) {
            *def = 0;  // the host selects the tile and asks it for a credential, which sends the request
            *autoLogon = TRUE;
        }
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential** out) override {
        if (i != 0 || !_cred || !out) return E_INVALIDARG;
        _cred->AddRef();
        *out = _cred;
        return S_OK;
    }

    /** Unattended mode, and this prompt hasn't sent its request yet. Only once: a denial isn't asked again. */
    bool AutoDue() const { return _auto && !_autoSent; }
    void AutoDone() { _autoSent = true; }

    /** Polls the agent's status file for the request until it's decided. */
    void StartWatch(const std::wstring& ref, long long created) {
        StopWatch();
        EnterCriticalSection(&_cs);
        _ref = ref;
        _created = created;
        _phase = PH_WAITING;
        LeaveCriticalSection(&_cs);
        ResetEvent(_stop);
        AddRef();  // released by the thread
        _thread = CreateThread(nullptr, 0, WatchProc, this, 0, nullptr);
        if (!_thread) Release();
    }

private:
    ~Provider() {
        StopWatch();
        if (_cred) {
            _cred->Detach();
            _cred->Release();
        }
        if (_events) _events->Release();
        if (_stop) CloseHandle(_stop);
        DeleteCriticalSection(&_cs);
        DllRelease();
    }

    void StopWatch() {
        if (!_thread) return;
        SetEvent(_stop);
        if (GetCurrentThreadId() != GetThreadId(_thread)) WaitForSingleObject(_thread, 5000);
        CloseHandle(_thread);
        _thread = nullptr;
    }

    void Finish(Phase ph, const std::wstring& why) {
        EnterCriticalSection(&_cs);
        _phase = ph;
        _why = why;
        ICredentialProviderEvents* e = _events;
        UINT_PTR ctx = _ctx;
        if (e) e->AddRef();
        LeaveCriticalSection(&_cs);
        if (e) {
            e->CredentialsChanged(ctx);  // the host calls GetCredentialCount on its own thread
            e->Release();
        }
    }

    static DWORD WINAPI WatchProc(LPVOID arg) {
        auto* self = static_cast<Provider*>(arg);
        std::wstring ref = self->_ref;
        long long created = self->_created;
        for (;;) {
            if (WaitForSingleObject(self->_stop, 2000) == WAIT_OBJECT_0) break;
            std::string st = ReadState(ref);
            long long age = (long long)_time64(nullptr) - created;
            if (st == "approved_once") {
                self->Finish(PH_APPROVED, L"");
                break;
            }
            if (st == "denied") {
                self->Finish(PH_FAILED, L"Your request was denied.");
                break;
            }
            if (st == "expired") {
                self->Finish(PH_FAILED, L"Nobody answered in time, so the request expired. You can send a new one.");
                break;
            }
            if (st == "rejected" || st == "error" || st == "removed") {
                self->Finish(PH_FAILED, L"The request didn't go through. Try Request Admin Access from the Start menu to see why.");
                break;
            }
            if (st.empty() && age > 120) {
                self->Finish(PH_FAILED, L"Family Elevate isn't responding on this PC right now. Try again in a few minutes.");
                break;
            }
            if (age > 15 * 60) {
                self->Finish(PH_FAILED, L"No answer after 15 minutes. You can send a new request.");
                break;
            }
        }
        self->Release();
        return 0;
    }

    friend class Credential;
    LONG _cRef = 1;
    CRITICAL_SECTION _cs;
    Credential* _cred = nullptr;
    ICredentialProviderEvents* _events = nullptr;
    UINT_PTR _ctx = 0;
    HANDLE _thread = nullptr, _stop = nullptr;
    std::wstring _ref, _why;
    long long _created = 0;
    Phase _phase = PH_IDLE;
    bool _auto = false, _autoSent = false;  // UI thread only
};

IFACEMETHODIMP Credential::SetSelected(BOOL* autoLogon) {
    *autoLogon = (_approved || (_provider && !_waiting && _provider->AutoDue())) ? TRUE : FALSE;
    return S_OK;
}

IFACEMETHODIMP Credential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* resp, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* cs,
                                            PWSTR* statusText, CREDENTIAL_PROVIDER_STATUS_ICON* icon) {
    *resp = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    *statusText = nullptr;
    *icon = CPSI_NONE;
    ZeroMemory(cs, sizeof(*cs));

    if (_approved) {
        // Approved by passkey for the request this tile sent: finish as the PC's admin account.
        AdminAccount a;
        if (!LoadAdminAccount(a)) {
            *icon = CPSI_ERROR;
            return CoStrDup(L"Approved, but the admin account for this prompt isn't set up on this PC. Ask your family admin.", statusText);
        }
        ULONG pkg = 0;
        HRESULT hr = NegotiatePackage(&pkg);
        if (SUCCEEDED(hr)) hr = PackLogon(a.domain, a.user, a.password, &cs->rgbSerialization, &cs->cbSerialization);
        if (FAILED(hr)) return hr;
        cs->ulAuthenticationPackage = pkg;
        cs->clsidCredentialProvider = CLSID_FamilyElevateCP;
        *resp = CPGSR_RETURN_CREDENTIAL_FINISHED;
        _approved = false;  // one action: a second Submit asks again
        return S_OK;
    }
    if (_waiting) {
        *icon = CPSI_WARNING;
        return CoStrDup(L"Still waiting for approval. Keep this window open.", statusText);
    }

    std::wstring reason = Trim(_reason);
    if (_provider && _provider->AutoDue()) {
        _provider->AutoDone();
        if (reason.empty()) reason = L"Sent automatically (unattended mode)";
    }
    Requester r;
    std::wstring ref;
    long long created = 0;
    if (!_provider || !GetRequester(r) || !WriteRequest(r, reason, ref, created)) {
        *icon = CPSI_ERROR;
        return CoStrDup(L"The request couldn't be saved. Is Family Elevate installed and running on this PC?", statusText);
    }
    _waiting = true;
    Interactive(false);
    Status(L"Waiting for approval from your family admin. Keep this window open; it continues by itself once approved.");
    _provider->StartWatch(ref, created);
    return S_OK;
}

// ─────────────────────────────────────────────────────────────── COM plumbing

class ClassFactory : public IClassFactory {
public:
    ClassFactory() { DllAddRef(); }
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG c = InterlockedDecrement(&_cRef);
        if (!c) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        *ppv = nullptr;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        Provider* p = new (std::nothrow) Provider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL lock) override {
        lock ? DllAddRef() : DllRelease();
        return S_OK;
    }

private:
    ~ClassFactory() { DllRelease(); }
    LONG _cRef = 1;
};

STDAPI DllCanUnloadNow() { return g_cRef > 0 ? S_FALSE : S_OK; }

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv) {
    if (!ppv) return E_INVALIDARG;
    *ppv = nullptr;
    if (clsid != CLSID_FamilyElevateCP) return CLASS_E_CLASSNOTAVAILABLE;
    ClassFactory* f = new (std::nothrow) ClassFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hinst = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}
