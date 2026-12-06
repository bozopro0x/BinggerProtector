#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 8)
struct CORINFO_METHOD_INFO_HEAD {
    void*     ftn;
    void*     scope;
    uint8_t*  ILCode;
    uint32_t  ILCodeSize;
    uint32_t  maxStack;
    uint32_t  EHcount;
    uint32_t  options;
};
#pragma pack(pop)

struct JitMethodEntry {
    void*          ftn;
    const uint8_t* encIL;
    uint32_t       ilSize;
    uint32_t       maxStack;
    uint32_t       token;
    uint32_t       reserved;
    uint64_t       authTag;
};

typedef int (__stdcall* FnCompileMethod)(
    void* thisPtr,
    void* comp,
    CORINFO_METHOD_INFO_HEAD* info,
    unsigned flags,
    uint8_t** nativeEntry,
    uint32_t* nativeSizeOfCode
);

typedef void* (__stdcall* FnGetJit)();

typedef BOOL (WINAPI* FnCryptProtectMem)(LPVOID pDataIn, DWORD cbDataIn, DWORD dwFlags);

static FnCompileMethod  g_origCompileMethod = nullptr;
static JitMethodEntry*  g_entries = nullptr;
static uint32_t         g_entryCount = 0;
static JitMethodEntry*  g_hashTable = nullptr;
static uint32_t         g_hashMask = 0;
static uint8_t*         g_protectedKeyPage = nullptr;
static bool             g_keyProtected = false;
static FnCryptProtectMem g_cryptProtectMem = nullptr;
static FnCryptProtectMem g_cryptUnprotectMem = nullptr;
static uint64_t         g_mvidHash = 0;
static CRITICAL_SECTION g_lock;
static volatile LONG    g_initialized = 0;

static const uint8_t g_wbSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint32_t Rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

static inline uint32_t HashPtr(void* p) {
    uint64_t v = (uint64_t)(uintptr_t)p;
    v ^= v >> 33;
    v *= 0xff51afd7ed558ccdULL;
    v ^= v >> 33;
    return (uint32_t)v;
}

static bool ReadPeSignature(HMODULE mod, uint32_t* outSig) {
    if (!mod || !outSig) return false;
    const uint8_t* base = (const uint8_t*)mod;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    *outSig = nt->Signature;
    return true;
}

static bool IsPebBeingDebugged() {
#if defined(_M_X64) || defined(__x86_64__)
    const uint8_t* peb = (const uint8_t*)__readgsqword(0x60);
    return peb && peb[2] != 0;
#elif defined(_M_IX86) || defined(__i386__)
    const uint8_t* peb = (const uint8_t*)__readfsdword(0x30);
    return peb && peb[2] != 0;
#else
    return false;
#endif
}

static void MixWhiteBoxKey(const uint8_t* shares32, uint64_t mvidHash, HMODULE hJit, uint8_t outKey[32]) {

    uint32_t sigJit = 0, sigK32 = 0;
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    if (!ReadPeSignature(hJit, &sigJit) || !ReadPeSignature(hK32, &sigK32) || IsDebuggerPresent() || IsPebBeingDebugged()) {

        sigJit ^= 0xDEAD1337U;
        sigK32 ^= 0xBEEF4242U;
    }

    uint64_t osBinding = ((uint64_t)sigJit << 32) | (uint64_t)sigK32;
    uint64_t acc = mvidHash ^ osBinding ^ 0x9E3779B97F4A7C15ULL;
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 32; ++i) {
            uint8_t src = (round == 0) ? shares32[i] : outKey[i];
            uint8_t s = g_wbSbox[(uint8_t)(src ^ (uint8_t)(acc >> ((i & 7) * 8)))];
            acc = (acc * 0x100000001B3ULL) ^ ((uint64_t)s << ((i & 3) * 8)) ^ (uint64_t)(i * 0x27 + round * 0x5D);
            outKey[i] = (uint8_t)(s ^ g_wbSbox[(uint8_t)(acc & 0xFF)]);
        }
    }
}

static void ChaCha20Block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t out[64]) {
    uint32_t st[16];
    st[0]  = 0x61707865;
    st[1]  = 0x3320646e;
    st[2]  = 0x79622d32;
    st[3]  = 0x6b206574;
    for (int i = 0; i < 8; ++i) {
        st[4 + i] = ((uint32_t)key[i * 4]) | ((uint32_t)key[i * 4 + 1] << 8) |
                    ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    }
    st[12] = counter;
    for (int i = 0; i < 3; ++i) {
        st[13 + i] = ((uint32_t)nonce[i * 4]) | ((uint32_t)nonce[i * 4 + 1] << 8) |
                     ((uint32_t)nonce[i * 4 + 2] << 16) | ((uint32_t)nonce[i * 4 + 3] << 24);
    }

    uint32_t x[16];
    memcpy(x, st, sizeof(x));

    #define QR(a,b,c,d) \
        x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 16); \
        x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 12); \
        x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 8);  \
        x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 7);

    for (int r = 0; r < 10; ++r) {
        QR(0, 4,  8, 12); QR(1, 5,  9, 13); QR(2, 6, 10, 14); QR(3, 7, 11, 15);
        QR(0, 5, 10, 15); QR(1, 6, 11, 12); QR(2, 7,  8, 13); QR(3, 4,  9, 14);
    }
    #undef QR

    for (int i = 0; i < 16; ++i) {
        uint32_t w = x[i] + st[i];
        out[i * 4 + 0] = (uint8_t)(w & 0xFF);
        out[i * 4 + 1] = (uint8_t)((w >> 8) & 0xFF);
        out[i * 4 + 2] = (uint8_t)((w >> 16) & 0xFF);
        out[i * 4 + 3] = (uint8_t)((w >> 24) & 0xFF);
    }
}

static uint64_t ComputeAuthTag(
    const uint8_t key[32],
    uint32_t token,
    uint32_t maxStack,
    uint32_t ilLen,
    const uint8_t* cipher,
    uint64_t mvidHash
) {
    uint64_t h = 0xCBF29CE484222325ULL ^ mvidHash;
    for (int i = 0; i < 32; ++i) {
        h ^= key[i];
        h *= 0x100000001B3ULL;
    }
    h ^= token;    h *= 0x100000001B3ULL;
    h ^= maxStack; h *= 0x100000001B3ULL;
    h ^= ilLen;    h *= 0x100000001B3ULL;
    for (uint32_t i = 0; i < ilLen; ++i) {
        h ^= cipher[i];
        h *= 0x100000001B3ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

static bool DecryptAndVerifyIL(
    const uint8_t* src,
    uint8_t* dst,
    uint32_t len,
    uint32_t token,
    uint32_t maxStack,
    uint64_t expectedTag
) {
    uint8_t localKey[32] = { 0 };
    EnterCriticalSection(&g_lock);
    bool keyReady = false;
    if (g_protectedKeyPage) {
        if (g_keyProtected && g_cryptUnprotectMem) {
            g_cryptUnprotectMem(g_protectedKeyPage, 32, 0);
        }
        memcpy(localKey, g_protectedKeyPage, 32);
        if (g_keyProtected && g_cryptProtectMem) {
            g_cryptProtectMem(g_protectedKeyPage, 32, 0);
        }
        keyReady = true;
    }
    LeaveCriticalSection(&g_lock);
    if (!keyReady) return false;

    uint64_t actualTag = ComputeAuthTag(localKey, token, maxStack, len, src, g_mvidHash);
    if (actualTag != expectedTag) {
        SecureZeroMemory(localKey, sizeof(localKey));
        return false;
    }

    uint8_t nonce[12];
    uint64_t nLo = g_mvidHash ^ ((uint64_t)token * 0x9E3779B97F4A7C15ULL);
    uint32_t nHi = token ^ len ^ 0xA55A3CC3U;
    memcpy(nonce, &nLo, 8);
    memcpy(nonce + 8, &nHi, 4);

    uint8_t block[64];
    uint32_t counter = 1;
    uint32_t i = 0;
    while (i < len) {
        ChaCha20Block(localKey, nonce, counter++, block);
        for (int b = 0; b < 64 && i < len; ++b, ++i) {
            dst[i] = src[i] ^ block[b];
        }
    }
    SecureZeroMemory(block, sizeof(block));
    SecureZeroMemory(localKey, sizeof(localKey));
    return true;
}

static const JitMethodEntry* FindEntry(void* ftn) {
    if (!g_hashTable || g_hashMask == 0 || !ftn) return nullptr;
    uint32_t idx = HashPtr(ftn) & g_hashMask;
    for (;;) {
        const JitMethodEntry* slot = &g_hashTable[idx];
        if (slot->ftn == nullptr) return nullptr;
        if (slot->ftn == ftn) return slot;
        idx = (idx + 1) & g_hashMask;
    }
}

static int __stdcall HookedCompileMethod(
    void* thisPtr,
    void* comp,
    CORINFO_METHOD_INFO_HEAD* info,
    unsigned flags,
    uint8_t** nativeEntry,
    uint32_t* nativeSizeOfCode
) {
    if (info != nullptr && g_hashTable != nullptr) {
        const JitMethodEntry* entry = FindEntry(info->ftn);
        if (entry != nullptr && entry->encIL != nullptr && entry->ilSize > 0) {
            uint8_t* tempIL = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, entry->ilSize);
            if (tempIL != nullptr) {
                if (!DecryptAndVerifyIL(entry->encIL, tempIL, entry->ilSize, entry->token, entry->maxStack, entry->authTag)) {
                    SecureZeroMemory(tempIL, entry->ilSize);
                    HeapFree(GetProcessHeap(), 0, tempIL);
                    return -1;
                }

                uint8_t* origIL = info->ILCode;
                uint32_t origSize = info->ILCodeSize;
                uint32_t origStack = info->maxStack;

                info->ILCode = tempIL;
                info->ILCodeSize = entry->ilSize;
                if (entry->maxStack > info->maxStack) {
                    info->maxStack = entry->maxStack;
                }

                int res = g_origCompileMethod(thisPtr, comp, info, flags, nativeEntry, nativeSizeOfCode);

                info->ILCode = origIL;
                info->ILCodeSize = origSize;
                info->maxStack = origStack;

                SecureZeroMemory(tempIL, entry->ilSize);
                HeapFree(GetProcessHeap(), 0, tempIL);
                return res;
            }
        }
    }
    return g_origCompileMethod(thisPtr, comp, info, flags, nativeEntry, nativeSizeOfCode);
}

static HMODULE FindClrJitModule() {
    const wchar_t* candidates[] = { L"clrjit.dll", L"mscorjit.dll" };
    for (int i = 0; i < 2; ++i) {
        HMODULE h = GetModuleHandleW(candidates[i]);
        if (h != nullptr) return h;
    }
    return nullptr;
}

static bool IsAddressInsideModule(HMODULE mod, const void* addr) {
    if (!mod || !addr) return false;
    const uint8_t* base = (const uint8_t*)mod;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    uintptr_t start = (uintptr_t)base;
    uintptr_t end = start + nt->OptionalHeader.SizeOfImage;
    uintptr_t p = (uintptr_t)addr;
    return p >= start && p < end;
}

#if defined(_M_IX86) && defined(_MSC_VER)
#pragma comment(linker, "/EXPORT:InstallJitHookEx=_InstallJitHookEx@20")
extern "C" int __stdcall InstallJitHookEx(
#else
extern "C" __declspec(dllexport) int __stdcall InstallJitHookEx(
#endif
    const JitMethodEntry* entries,
    uint32_t count,
    const uint8_t* keyShares32,
    uint64_t mvidHash
) {
    if (!entries || count == 0 || !keyShares32) return -1;

    if (InterlockedCompareExchange(&g_initialized, 1, 0) != 0) {
        return 0;
    }

    InitializeCriticalSection(&g_lock);
    EnterCriticalSection(&g_lock);

    HMODULE hJit = FindClrJitModule();
    if (!hJit) {
        LeaveCriticalSection(&g_lock);
        return -2;
    }

    FnGetJit pGetJit = (FnGetJit)GetProcAddress(hJit, "getJit");
    if (!pGetJit) {
        LeaveCriticalSection(&g_lock);
        return -3;
    }

    void* jitObj = pGetJit();
    if (!jitObj) {
        LeaveCriticalSection(&g_lock);
        return -4;
    }

    void** vtable = *(void***)jitObj;
    if (!vtable || !vtable[0]) {
        LeaveCriticalSection(&g_lock);
        return -5;
    }

    if (!IsAddressInsideModule(hJit, vtable[0])) {
        LeaveCriticalSection(&g_lock);
        return -6;
    }

    HMODULE hCrypt32 = LoadLibraryW(L"crypt32.dll");
    if (hCrypt32) {
        g_cryptProtectMem = (FnCryptProtectMem)GetProcAddress(hCrypt32, "CryptProtectMemory");
        g_cryptUnprotectMem = (FnCryptProtectMem)GetProcAddress(hCrypt32, "CryptUnprotectMemory");
    }

    g_protectedKeyPage = (uint8_t*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_protectedKeyPage) {
        LeaveCriticalSection(&g_lock);
        return -11;
    }
    VirtualLock(g_protectedKeyPage, 64);

    uint8_t tempKey[32] = { 0 };
    MixWhiteBoxKey(keyShares32, mvidHash, hJit, tempKey);
    memcpy(g_protectedKeyPage, tempKey, 32);
    SecureZeroMemory(tempKey, sizeof(tempKey));
    if (g_cryptProtectMem && g_cryptUnprotectMem) {
        g_keyProtected = g_cryptProtectMem(g_protectedKeyPage, 32, 0) != FALSE;
    }
    g_mvidHash = mvidHash;

    JitMethodEntry* copyEntries = (JitMethodEntry*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(JitMethodEntry) * count);
    if (!copyEntries) {
        LeaveCriticalSection(&g_lock);
        return -7;
    }

    for (uint32_t i = 0; i < count; ++i) {
        copyEntries[i] = entries[i];
        if (entries[i].encIL && entries[i].ilSize > 0) {
            uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, entries[i].ilSize);
            if (!buf) {
                LeaveCriticalSection(&g_lock);
                return -8;
            }
            memcpy(buf, entries[i].encIL, entries[i].ilSize);
            copyEntries[i].encIL = buf;
        }
    }

    uint32_t cap = 16;
    while (cap < count * 2) cap <<= 1;
    JitMethodEntry* table = (JitMethodEntry*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(JitMethodEntry) * cap);
    if (!table) {
        LeaveCriticalSection(&g_lock);
        return -9;
    }
    uint32_t mask = cap - 1;
    for (uint32_t i = 0; i < count; ++i) {
        if (!copyEntries[i].ftn) continue;
        uint32_t idx = HashPtr(copyEntries[i].ftn) & mask;
        while (table[idx].ftn != nullptr) {
            idx = (idx + 1) & mask;
        }
        table[idx] = copyEntries[i];
    }

    g_entries = copyEntries;
    g_entryCount = count;
    g_hashTable = table;
    g_hashMask = mask;
    g_origCompileMethod = (FnCompileMethod)vtable[0];

    DWORD oldProt = 0;
    if (!VirtualProtect(&vtable[0], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        LeaveCriticalSection(&g_lock);
        return -10;
    }

    vtable[0] = (void*)&HookedCompileMethod;
    VirtualProtect(&vtable[0], sizeof(void*), oldProt, &oldProt);

    LeaveCriticalSection(&g_lock);
    return 1;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    return TRUE;
}
