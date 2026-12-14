/*
 * Windows Server 2008 SP2 (NT 6.0) Compatibility Shim for Rust 1.77 std::sync::RwLock.
 *
 * Defines BOTH `TryAcquireSRWLock*` and `__imp_TryAcquireSRWLock*` in `libnt60compat.a`
 * before `-lkernel32` / `-lwindows`, so GNU ld never pulls the static IAT import object
 * from `libkernel32.a`. At runtime, dynamically probes `kernel32.dll` via `GetProcAddress`
 * (using native NT 6.1+ implementation on Win7 / Server 2008 R2 / Win10+, and returning 0
 * cleanly on Windows Server 2008 SP2 NT 6.0).
 */
typedef void *PVOID;
typedef void *HMODULE;
typedef const char *LPCSTR;
typedef unsigned char BOOLEAN;
typedef long LONG;
typedef struct { PVOID Ptr; } SRWLOCK, *PSRWLOCK;
typedef void *(__stdcall *FARPROC)(void);

__declspec(dllimport) HMODULE __stdcall GetModuleHandleA(LPCSTR lpModuleName);
__declspec(dllimport) FARPROC __stdcall GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
LONG _InterlockedExchange(LONG volatile *Target, LONG Value);

typedef BOOLEAN (__stdcall *PFN_TryAcquireSRWLock)(PSRWLOCK);

BOOLEAN __stdcall TryAcquireSRWLockExclusive(PSRWLOCK lock) {
    static PFN_TryAcquireSRWLock fn = (PFN_TryAcquireSRWLock)0;
    static volatile LONG initialized = 0;
    if (initialized == 0) {
        HMODULE h = GetModuleHandleA("kernel32.dll");
        if (h != (HMODULE)0) {
            fn = (PFN_TryAcquireSRWLock)GetProcAddress(h, "TryAcquireSRWLockExclusive");
        }
        _InterlockedExchange(&initialized, 1);
    }
    return fn != (PFN_TryAcquireSRWLock)0 ? fn(lock) : 0;
}

BOOLEAN __stdcall TryAcquireSRWLockShared(PSRWLOCK lock) {
    static PFN_TryAcquireSRWLock fn = (PFN_TryAcquireSRWLock)0;
    static volatile LONG initialized = 0;
    if (initialized == 0) {
        HMODULE h = GetModuleHandleA("kernel32.dll");
        if (h != (HMODULE)0) {
            fn = (PFN_TryAcquireSRWLock)GetProcAddress(h, "TryAcquireSRWLockShared");
        }
        _InterlockedExchange(&initialized, 1);
    }
    return fn != (PFN_TryAcquireSRWLock)0 ? fn(lock) : 0;
}

BOOLEAN (__stdcall *__imp_TryAcquireSRWLockExclusive)(PSRWLOCK) = TryAcquireSRWLockExclusive;
BOOLEAN (__stdcall *__imp_TryAcquireSRWLockShared)(PSRWLOCK) = TryAcquireSRWLockShared;
