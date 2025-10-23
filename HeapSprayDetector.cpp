/*******************************************************************************
 * HeapSprayDetector - Détecteur Heap Spraying & Shellcode
 *
 * Ayi NEDJIMI Consultants - Forensics & Security Suite
 * Série 3 : Outils Forensics Mémoire & Processus
 *
 * Description : Détection heap spraying, patterns shellcode, ROP gadgets
 *               en mémoire processus
 *
 * Fonctionnalités :
 *   - Énumération régions mémoire via VirtualQueryEx
 *   - Détection allocations heap larges avec patterns répétitifs
 *   - Scanner NOP sleds (0x90), egg hunters, shellcode patterns
 *   - Calcul entropie Shannon pour shellcode encodé
 *   - Recherche ROP gadgets (pop/ret, xchg/ret patterns)
 *   - Dump régions suspectes pour analyse
 *   - Export rapport CSV UTF-8 BOM
 *
 * Compilation : Voir go.bat
 ******************************************************************************/

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <sstream>
#include <fstream>
#include <iomanip>
#include <map>
#include <cmath>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "psapi.lib")

// Constantes
#define WM_SCAN_COMPLETE (WM_USER + 1)
#define IDC_LISTVIEW 1001
#define IDC_COMBO_PROCESS 1002
#define IDC_BTN_SCAN 1003
#define IDC_BTN_DUMP 1004
#define IDC_BTN_EXPORT 1005
#define IDC_STATUS 1006

// RAII Handle Wrapper
class AutoHandle {
    HANDLE h;
public:
    AutoHandle(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~AutoHandle() { if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h); }
    operator HANDLE() const { return h; }
    HANDLE* operator&() { return &h; }
    HANDLE get() const { return h; }
    bool isValid() const { return h != INVALID_HANDLE_VALUE && h != NULL; }
};

// Structure Région Suspecte
struct SuspiciousRegion {
    PVOID address;
    SIZE_T size;
    DWORD protection;
    double entropy;
    std::wstring patternDetected;
    std::wstring criticality;
};

// Globales
HWND g_hListView = NULL;
HWND g_hComboProcess = NULL;
HWND g_hStatus = NULL;
std::vector<SuspiciousRegion> g_regions;
std::mutex g_mutex;
std::wofstream g_logFile;
DWORD g_selectedPID = 0;

// Prototypes
LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
void InitListView(HWND hList);
void PopulateProcessList();
void Log(const std::wstring& message);
void ScanProcess();
void DumpSelectedRegion();
void ExportToCSV();
double CalculateEntropy(const BYTE* data, SIZE_T size);
bool DetectNopSled(const BYTE* data, SIZE_T size);
bool DetectEggHunter(const BYTE* data, SIZE_T size);
bool DetectShellcodePatterns(const BYTE* data, SIZE_T size);
int CountRopGadgets(const BYTE* data, SIZE_T size);
std::wstring GetProtectionString(DWORD protect);
std::wstring GetCriticality(double entropy, const std::wstring& pattern);

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser log
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logPath = std::wstring(tempPath) + L"WinTools_HeapSprayDetector_log.txt";
    g_logFile.open(logPath, std::ios::app);
    g_logFile.imbue(std::locale(g_logFile.getloc(), new std::codecvt_utf8<wchar_t>));

    Log(L"========== HeapSprayDetector - Démarrage ==========");

    // Activer privilège SeDebugPrivilege
    HANDLE hToken;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &hToken)) {
        TOKEN_PRIVILEGES tp;
        LUID luid;
        LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &luid);
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
        CloseHandle(hToken);
    }

    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icex = { sizeof(INITCOMMONCONTROLSEX), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icex);

    // Classe de fenêtre
    WNDCLASSEXW wc = { sizeof(WNDCLASSEXW) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"HeapSprayDetectorClass";
    wc.hIcon = LoadIcon(NULL, IDI_WARNING);
    wc.hIconSm = LoadIcon(NULL, IDI_WARNING);

    if (!RegisterClassExW(&wc)) {
        MessageBoxW(NULL, L"Échec d'enregistrement de la classe!", L"Erreur", MB_ICONERROR);
        return 1;
    }

    // Créer fenêtre
    HWND hWnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        wc.lpszClassName,
        L"Heap Spray Detector - Ayi NEDJIMI Consultants",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1200, 700,
        NULL, NULL, hInstance, NULL
    );

    if (!hWnd) {
        MessageBoxW(NULL, L"Échec de création de fenêtre!", L"Erreur", MB_ICONERROR);
        return 1;
    }

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    // Boucle de messages
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    g_logFile.close();
    return (int)msg.wParam;
}

// Procédure de fenêtre
LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static HINSTANCE hInst;

    switch (msg) {
    case WM_CREATE: {
        hInst = ((LPCREATESTRUCT)lParam)->hInstance;

        // Combo box processus
        CreateWindowW(L"STATIC", L"Processus cible:",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            10, 15, 120, 20, hWnd, NULL, hInst, NULL);

        g_hComboProcess = CreateWindowW(L"COMBOBOX", L"",
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            140, 10, 400, 300, hWnd, (HMENU)IDC_COMBO_PROCESS, hInst, NULL);

        PopulateProcessList();

        // ListView
        g_hListView = CreateWindowExW(
            0, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | WS_BORDER,
            10, 50, 1160, 540,
            hWnd, (HMENU)IDC_LISTVIEW, hInst, NULL
        );
        InitListView(g_hListView);

        // Boutons
        CreateWindowW(L"BUTTON", L"Scanner Processus",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            560, 10, 180, 30, hWnd, (HMENU)IDC_BTN_SCAN, hInst, NULL);

        CreateWindowW(L"BUTTON", L"Dump Région",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            750, 10, 120, 30, hWnd, (HMENU)IDC_BTN_DUMP, hInst, NULL);

        CreateWindowW(L"BUTTON", L"Exporter CSV",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            880, 10, 130, 30, hWnd, (HMENU)IDC_BTN_EXPORT, hInst, NULL);

        // Barre de statut
        g_hStatus = CreateWindowW(L"STATIC", L"Sélectionnez un processus et cliquez sur 'Scanner Processus'",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            10, 600, 1160, 20, hWnd, (HMENU)IDC_STATUS, hInst, NULL);

        return 0;
    }

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_BTN_SCAN: {
            int sel = ComboBox_GetCurSel(g_hComboProcess);
            if (sel == CB_ERR) {
                MessageBoxW(hWnd, L"Veuillez sélectionner un processus", L"Info", MB_ICONINFORMATION);
                break;
            }

            g_selectedPID = (DWORD)ComboBox_GetItemData(g_hComboProcess, sel);
            SetWindowTextW(g_hStatus, L"Scan en cours...");
            std::thread(ScanProcess).detach();
            break;
        }
        case IDC_BTN_DUMP:
            DumpSelectedRegion();
            break;
        case IDC_BTN_EXPORT:
            ExportToCSV();
            break;
        }
        break;

    case WM_SCAN_COMPLETE:
        SetWindowTextW(g_hStatus, L"Scan terminé");
        break;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// Initialiser ListView
void InitListView(HWND hList) {
    ListView_SetExtendedListViewStyle(hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH };
    const wchar_t* headers[] = { L"Adresse", L"Taille", L"Protection", L"Entropie", L"Pattern Détecté", L"Criticité" };
    int widths[] = { 120, 120, 150, 100, 380, 100 };

    for (int i = 0; i < 6; i++) {
        col.pszText = (LPWSTR)headers[i];
        col.cx = widths[i];
        ListView_InsertColumn(hList, i, &col);
    }
}

// Peupler liste processus
void PopulateProcessList() {
    ComboBox_ResetContent(g_hComboProcess);

    AutoHandle hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (!hSnapshot.isValid()) return;

    PROCESSENTRY32W pe = { sizeof(PROCESSENTRY32W) };
    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4) continue;

            std::wstringstream ss;
            ss << pe.szExeFile << L" (PID: " << pe.th32ProcessID << L")";

            int index = ComboBox_AddString(g_hComboProcess, ss.str().c_str());
            ComboBox_SetItemData(g_hComboProcess, index, pe.th32ProcessID);

        } while (Process32NextW(hSnapshot, &pe));
    }

    ComboBox_SetCurSel(g_hComboProcess, 0);
}

// Logging
void Log(const std::wstring& message) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    std::wstringstream ss;
    ss << std::setfill(L'0')
       << std::setw(2) << st.wHour << L":"
       << std::setw(2) << st.wMinute << L":"
       << std::setw(2) << st.wSecond << L" - " << message << std::endl;

    if (g_logFile.is_open()) {
        g_logFile << ss.str();
        g_logFile.flush();
    }
}

// Scanner le processus
void ScanProcess() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_regions.clear();
    ListView_DeleteAllItems(g_hListView);

    Log(L"Début scan PID " + std::to_wstring(g_selectedPID));

    // Ouvrir processus
    AutoHandle hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        FALSE, g_selectedPID
    );

    if (!hProcess.isValid()) {
        Log(L"ERREUR: Impossible d'ouvrir processus");
        MessageBoxW(GetParent(g_hListView), L"Échec d'ouverture du processus", L"Erreur", MB_ICONERROR);
        return;
    }

    // Scanner espace d'adressage
    PVOID address = NULL;
    MEMORY_BASIC_INFORMATION mbi;

    while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        // Filtrer régions intéressantes
        if (mbi.State == MEM_COMMIT &&
            (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
            mbi.RegionSize >= 1048576) {  // >= 1 MB (potentiel heap spray)

            // Lire région
            std::vector<BYTE> buffer(mbi.RegionSize);
            SIZE_T bytesRead;

            if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead)) {

                // Calculer entropie
                double entropy = CalculateEntropy(buffer.data(), bytesRead);

                // Détecter patterns
                std::wstring pattern = L"";
                bool suspicious = false;

                if (DetectNopSled(buffer.data(), bytesRead)) {
                    pattern += L"NOP sled; ";
                    suspicious = true;
                }

                if (DetectEggHunter(buffer.data(), bytesRead)) {
                    pattern += L"Egg hunter; ";
                    suspicious = true;
                }

                if (DetectShellcodePatterns(buffer.data(), bytesRead)) {
                    pattern += L"Shellcode patterns; ";
                    suspicious = true;
                }

                int ropCount = CountRopGadgets(buffer.data(), bytesRead);
                if (ropCount > 10) {
                    pattern += L"ROP gadgets (" + std::to_wstring(ropCount) + L"); ";
                    suspicious = true;
                }

                // Entropie élevée = shellcode encodé possible
                if (entropy > 7.0) {
                    pattern += L"Haute entropie (encodé); ";
                    suspicious = true;
                }

                if (suspicious) {
                    SuspiciousRegion region;
                    region.address = mbi.BaseAddress;
                    region.size = mbi.RegionSize;
                    region.protection = mbi.Protect;
                    region.entropy = entropy;
                    region.patternDetected = pattern.empty() ? L"Aucun" : pattern;
                    region.criticality = GetCriticality(entropy, pattern);

                    g_regions.push_back(region);

                    Log(L"Région suspecte: " + std::to_wstring((ULONG_PTR)region.address) +
                        L" - " + region.patternDetected);
                }
            }
        }

        address = (PVOID)((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize);
    }

    // Remplir ListView
    int index = 0;
    for (const auto& region : g_regions) {
        LVITEMW item = { LVIF_TEXT };
        item.iItem = index++;

        std::wstringstream addrSS;
        addrSS << L"0x" << std::hex << std::uppercase << (ULONG_PTR)region.address;
        std::wstring addrStr = addrSS.str();
        item.pszText = (LPWSTR)addrStr.c_str();
        ListView_InsertItem(g_hListView, &item);

        std::wstring sizeStr = std::to_wstring(region.size / 1024) + L" KB";
        ListView_SetItemText(g_hListView, item.iItem, 1, (LPWSTR)sizeStr.c_str());

        std::wstring protStr = GetProtectionString(region.protection);
        ListView_SetItemText(g_hListView, item.iItem, 2, (LPWSTR)protStr.c_str());

        std::wstringstream entropySS;
        entropySS << std::fixed << std::setprecision(2) << region.entropy;
        std::wstring entropyStr = entropySS.str();
        ListView_SetItemText(g_hListView, item.iItem, 3, (LPWSTR)entropyStr.c_str());

        ListView_SetItemText(g_hListView, item.iItem, 4, (LPWSTR)region.patternDetected.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 5, (LPWSTR)region.criticality.c_str());
    }

    Log(L"Scan terminé: " + std::to_wstring(g_regions.size()) + L" région(s) suspecte(s)");
    PostMessage(GetParent(g_hListView), WM_SCAN_COMPLETE, 0, 0);
}

// Calculer entropie Shannon
double CalculateEntropy(const BYTE* data, SIZE_T size) {
    if (size == 0) return 0.0;

    std::map<BYTE, int> freq;
    for (SIZE_T i = 0; i < size; i++) {
        freq[data[i]]++;
    }

    double entropy = 0.0;
    for (const auto& pair : freq) {
        double p = (double)pair.second / size;
        entropy -= p * log2(p);
    }

    return entropy;
}

// Détecter NOP sled
bool DetectNopSled(const BYTE* data, SIZE_T size) {
    int nopCount = 0;
    for (SIZE_T i = 0; i < size; i++) {
        if (data[i] == 0x90) {  // NOP opcode
            nopCount++;
            if (nopCount > 100) return true;
        }
        else {
            nopCount = 0;
        }
    }
    return false;
}

// Détecter egg hunter
bool DetectEggHunter(const BYTE* data, SIZE_T size) {
    // Pattern classique : tag répété (ex: w00tw00t = 0x77303074)
    if (size < 8) return false;

    for (SIZE_T i = 0; i < size - 8; i++) {
        DWORD tag1 = *(DWORD*)(data + i);
        DWORD tag2 = *(DWORD*)(data + i + 4);

        if (tag1 == tag2 && tag1 != 0 && tag1 != 0xFFFFFFFF) {
            // Vérifier répétition supplémentaire dans fenêtre 1KB
            SIZE_T window = min(1024, size - i);
            int repeatCount = 0;

            for (SIZE_T j = i; j < i + window - 4; j++) {
                if (*(DWORD*)(data + j) == tag1) {
                    repeatCount++;
                }
            }

            if (repeatCount > 10) return true;
        }
    }

    return false;
}

// Détecter patterns shellcode
bool DetectShellcodePatterns(const BYTE* data, SIZE_T size) {
    // Patterns Win32 API shellcode communs
    const BYTE patterns[][8] = {
        { 0x64, 0x8B, 0x00 },              // mov eax, fs:[xxx] (PEB access)
        { 0x64, 0xA1, 0x30, 0x00 },        // mov eax, fs:[0x30] (PEB)
        { 0x8B, 0x40, 0x0C },              // mov eax, [eax+0xC] (LDR)
        { 0xFF, 0xD0 },                    // call eax (dynamic call)
        { 0xFF, 0xE0 }                     // jmp eax
    };

    int patternMatches = 0;

    for (const auto& pattern : patterns) {
        SIZE_T patternLen = 0;
        for (int i = 0; i < 8 && pattern[i] != 0; i++) patternLen++;

        for (SIZE_T i = 0; i < size - patternLen; i++) {
            bool match = true;
            for (SIZE_T j = 0; j < patternLen; j++) {
                if (data[i + j] != pattern[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                patternMatches++;
                if (patternMatches >= 3) return true;
            }
        }
    }

    return false;
}

// Compter ROP gadgets
int CountRopGadgets(const BYTE* data, SIZE_T size) {
    int gadgetCount = 0;

    for (SIZE_T i = 0; i < size - 2; i++) {
        // pop reg; ret
        if ((data[i] >= 0x58 && data[i] <= 0x5F) && data[i + 1] == 0xC3) {
            gadgetCount++;
        }
        // xchg reg,reg; ret
        else if (data[i] == 0x87 && data[i + 2] == 0xC3) {
            gadgetCount++;
        }
        // ret
        else if (data[i] == 0xC3) {
            gadgetCount++;
        }
    }

    return gadgetCount;
}

// Obtenir string protection
std::wstring GetProtectionString(DWORD protect) {
    std::wstring result;

    if (protect & PAGE_EXECUTE_READWRITE) result += L"RWX";
    else if (protect & PAGE_EXECUTE_READ) result += L"RX";
    else if (protect & PAGE_READWRITE) result += L"RW";
    else if (protect & PAGE_READONLY) result += L"R";
    else result += L"Unknown";

    if (protect & PAGE_GUARD) result += L" +GUARD";
    if (protect & PAGE_NOCACHE) result += L" +NOCACHE";

    return result;
}

// Obtenir criticité
std::wstring GetCriticality(double entropy, const std::wstring& pattern) {
    int score = 0;

    if (pattern.find(L"NOP sled") != std::wstring::npos) score += 3;
    if (pattern.find(L"Egg hunter") != std::wstring::npos) score += 4;
    if (pattern.find(L"Shellcode patterns") != std::wstring::npos) score += 5;
    if (pattern.find(L"ROP gadgets") != std::wstring::npos) score += 3;
    if (entropy > 7.5) score += 4;
    else if (entropy > 7.0) score += 2;

    if (score >= 8) return L"CRITIQUE";
    else if (score >= 5) return L"ÉLEVÉE";
    else return L"MOYENNE";
}

// Dump région sélectionnée
void DumpSelectedRegion() {
    int selected = ListView_GetNextItem(g_hListView, -1, LVNI_SELECTED);
    if (selected == -1) {
        MessageBoxW(GetParent(g_hListView), L"Aucune région sélectionnée", L"Info", MB_ICONINFORMATION);
        return;
    }

    if (selected >= (int)g_regions.size()) return;

    const auto& region = g_regions[selected];

    // Ouvrir processus
    AutoHandle hProcess = OpenProcess(PROCESS_VM_READ, FALSE, g_selectedPID);
    if (!hProcess.isValid()) {
        MessageBoxW(GetParent(g_hListView), L"Échec d'ouverture du processus", L"Erreur", MB_ICONERROR);
        return;
    }

    // Lire région
    std::vector<BYTE> buffer(region.size);
    SIZE_T bytesRead;

    if (!ReadProcessMemory(hProcess, region.address, buffer.data(), region.size, &bytesRead)) {
        MessageBoxW(GetParent(g_hListView), L"Échec de lecture mémoire", L"Erreur", MB_ICONERROR);
        return;
    }

    // Sauvegarder dump
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);

    std::wstringstream filename;
    filename << tempPath << L"heapspray_" << g_selectedPID << L"_"
             << std::hex << (ULONG_PTR)region.address << L".bin";

    std::ofstream dumpFile(filename.str(), std::ios::binary);
    dumpFile.write((char*)buffer.data(), bytesRead);
    dumpFile.close();

    std::wstring msg = L"Dump sauvegardé: " + filename.str();
    MessageBoxW(GetParent(g_hListView), msg.c_str(), L"Succès", MB_ICONINFORMATION);
    Log(msg);
}

// Export CSV
void ExportToCSV() {
    wchar_t filename[MAX_PATH] = L"heapspray_analysis.csv";

    OPENFILENAMEW ofn = { sizeof(OPENFILENAMEW) };
    ofn.hwndOwner = GetParent(g_hListView);
    ofn.lpstrFilter = L"CSV Files\0*.csv\0All Files\0*.*\0";
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) return;

    std::wofstream csvFile(filename, std::ios::binary);

    // UTF-8 BOM
    const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    csvFile.write((wchar_t*)bom, sizeof(bom));
    csvFile.imbue(std::locale(csvFile.getloc(), new std::codecvt_utf8<wchar_t, 0x10ffff, std::consume_header>));

    // En-têtes
    csvFile << L"Adresse,Taille,Protection,Entropie,PatternDétecté,Criticité\n";

    // Données
    for (const auto& region : g_regions) {
        csvFile << L"0x" << std::hex << std::uppercase << (ULONG_PTR)region.address << L","
                << std::dec << region.size << L","
                << L"\"" << GetProtectionString(region.protection) << L"\","
                << std::fixed << std::setprecision(2) << region.entropy << L","
                << L"\"" << region.patternDetected << L"\","
                << L"\"" << region.criticality << L"\"\n";
    }

    csvFile.close();

    std::wstring msg = L"Export CSV terminé: " + std::wstring(filename);
    MessageBoxW(GetParent(g_hListView), msg.c_str(), L"Succès", MB_ICONINFORMATION);
    Log(msg);
}
