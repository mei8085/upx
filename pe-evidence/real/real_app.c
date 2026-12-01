/* real_app.c -- realistic import surface for the UPX PE import evidence report.
 *
 * Built with:  zig cc -target x86_64-windows-gnu (and x86-windows-gnu)
 * The program calls APIs across several DLLs so that a real compiler/linker
 * emits conventional import descriptors, ILT/IAT and call-site references.
 * It is never executed in this analysis environment (Linux host, no Wine);
 * only its static import structure is studied before/after UPX.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <stdio.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

static int use_result(unsigned long long v) {
    /* keep results live so the calls are not optimized away */
    static volatile unsigned long long sink;
    sink = v;
    return sink != 0xdeadbeefULL ? 0 : 1;
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show) {
    (void)hInst; (void)hPrev; (void)cmd; (void)show;
    DWORD tick = GetTickCount();
    HANDLE hf = CreateFileA("C:\\Windows\\Temp\\upx-evidence.tmp",
                            GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hf, "upx import evidence\n", 20, &written, NULL);
        CloseHandle(hf);
    }

    WSADATA wsa;
    int ws = WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr;
    ZeroMemory(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (s != INVALID_SOCKET) {
        connect(s, (struct sockaddr *)&addr, sizeof(addr));
        const char req[] = "GET / HTTP/1.0\r\n\r\n";
        send(s, req, (int)sizeof(req) - 1, 0);
        char buf[256];
        recv(s, buf, sizeof(buf), 0);
        closesocket(s);
    }
    if (ws == 0) WSACleanup();

    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\UPX-Evidence", 0,
                      KEY_READ, &k) == ERROR_SUCCESS) {
        char val[128];
        DWORD len = sizeof(val), type = 0;
        RegQueryValueExA(k, "sample", NULL, &type, (LPBYTE)val, &len);
        RegCloseKey(k);
    }

    CoInitialize(NULL);
    MessageBoxA(NULL, "UPX import evidence", "real_app", MB_OK);
    CoUninitialize();

    printf("tick=%lu\n", tick);
    return use_result(tick);
}

int main(void) {
    /* console entry also exercises the same import set */
    return WinMain(GetModuleHandleA(NULL), NULL, GetCommandLineA(), SW_SHOW);
}
