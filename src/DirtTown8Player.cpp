// DirtTown8Player 1.0.1. Dirt Town Mod Loader 2.4.0 SDK, Windows x64.
// Changes fixed numeric operands in this game's loaded image at startup.
// Game logs are mirrored beside this DLL. No writes to the original files.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include "modloader.h"
#include "GameLogs.hpp"

namespace {
using Byte = uint8_t;
constexpr char name[] = "DirtTown8Player";
constexpr char gameId[] = "5c25db8fe242";
static_assert(sizeof(void*) == 8 && offsetof(MLApi, game_id) == 0x98);
static_assert(offsetof(MLApi, Setting) == 0x40 && offsetof(MLApi, Log) == 0x18);

template<size_t N>
bool same(const void* p, const char (&text)[N], size_t count = N-1) {
    const volatile Byte* b = static_cast<const volatile Byte*>(p);
    if (!b) return false;
    for (size_t i=0; i<count; ++i)
        if (b[i] != static_cast<Byte>(text[i])) return false;
    return true;
}

bool supported(const MLApi* api) {
    Byte* g = api->game;
    if (!g || g != reinterpret_cast<Byte*>(GetModuleHandleW(nullptr)) ||
        !same(api->game_id, gameId, sizeof(gameId))) return false;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew != 0x80) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE &&
           nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
           nt->FileHeader.TimeDateStamp == 0x6B1ABB12 &&
           nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
           nt->OptionalHeader.SizeOfImage == 0x2173000 &&
           nt->OptionalHeader.AddressOfEntryPoint == 0x1420 &&
           same(g + 0x1C88E39, "5c25db8fe242\0" "0.2.0\0");
}

// These are the surrounding instructions of the exact supported game build.
// A mismatch anywhere prevents all changes, including cosmetic messages.
struct Window { DWORD rva; const char* expected; size_t length; };
template<size_t N>
constexpr Window check(DWORD rva, const char (&expected)[N]) {
    return {rva,expected,N-1};
}
constexpr Window windows[] = {
    check(0xB51028, "\x41\xb8\x01\x00\x00\x00\x45\x89\x46\x08\x48\x39\xca"),
    check(0xB52A9C, "\x41\x83\xc0\x01\xe9\x89\xe5\xff\xff"),
    check(0xB51108, "\x41\x83\xf8\x03\x0f\x8f\x3a\x57\x00\x00"),
    check(0xB2EE84, "\x8b\xb4\x24\x90\x01\x00\x00\x8d\x46\xff\x83\xf8\x02\x0f\x87\x81\x03\x00\x00"),
    check(0xB51A87, "\x41\x83\xfc\x03\x76\x15\x41\xb8\x04\x00\x00\x00\x44\x89\xe2\x48\x8d\x0d\x63\x94\x13\x01"),
    check(0xB5684C, "\xba\x04\x00\x00\x00\x48\x8d\x0d\x00\x44\x13\x01"),
    check(0xB56865, "\x41\xc7\x46\x08\xff\xff\xff\xff\xba\x04\x00\x00\x00\x48\x89\xf9\xe8\xe6\x3b\xcc\xff"),
    check(0xB2F218, "\x41\xb8\x04\x00\x00\x00\x89\xf2\x48\x8d\x0d\xa9\xae\x15\x01"),
    // Leave the existing bounds for walkers, roster entries and peer links alone.
    check(0xEFEFFA, "\x48\x83\xc3\x01\x48\x83\xfb\x08\x0f\x84\x46\x06\x00\x00"),
    check(0xB51A53, "\x83\x7d\x00\x07\x0f\x87\xcf\x0d\x00\x00"),
    check(0xB51DE0, "\x83\x3b\x07\x0f\x87\x43\x0a\x00\x00"),
    check(0xB52619, "\x83\xfa\x07\x0f\x87\x9d\x29\x00\x00"),
};
DWORD mismatch(const Byte* g) {
    for (const auto& w : windows) {
        for (size_t i=0; i<w.length; ++i) {
            if (static_cast<const volatile Byte*>(g)[w.rva+i] != static_cast<Byte>(w.expected[i]))
                return w.rva;
        }
    }
    return 0;
}

struct Change { DWORD rva; Byte stock, active; };
Change changes[] = {
    {0xB5684D, 4, 8}, // host capacity log
    {0xB5686E, 4, 8}, // session-full reply
    {0xB2F21A, 4, 8}, // client diagnostic
    {0xB51A8F, 4, 8}, // roster diagnostic
    {0xB51A8A, 3, 7}, // warn only for IDs beyond the existing walker range
    {0xB2EE90, 2, 6}, // unsigned guest ID minus one <= 6, including reconnect
    {0xB5102A, 1, 1}, // first guest ID, optional private test only
    {0xB5110B, 3, 7}  // host maximum guest ID, applied last
};
constexpr DWORD pages[] = {0xB2E000,0xB2F000,0xB51000,0xB56000};
constexpr unsigned pageCount = sizeof(pages)/sizeof(pages[0]);
constexpr unsigned changeCount = sizeof(changes)/sizeof(changes[0]);
Byte* installed = nullptr;

bool matches(const volatile Byte* g, bool active) {
    for (const auto& c : changes)
        if (g[c.rva] != (active ? c.active : c.stock)) return false;
    return true;
}
void writeValues(volatile Byte* g, bool active) {
    for (unsigned i=0; i<changeCount; ++i) {
        const auto& c = changes[active ? i : changeCount-1-i];
        if (c.active != c.stock) g[c.rva] = active ? c.active : c.stock;
    }
}
bool flush(Byte* g) {
    bool ok=true;
    for (DWORD p : pages)
        if (!FlushInstructionCache(GetCurrentProcess(),g+p,4096)) ok=false;
    return ok;
}
bool changeCapacity(Byte* g, bool enable, const MLApi* api) {
    DWORD old[pageCount];
    unsigned open=0;
    for (; open<pageCount; ++open) {
        if (!VirtualProtect(g+pages[open],4096,PAGE_EXECUTE_READWRITE,&old[open])) break;
    }
    bool done=false;
    if (open==pageCount && matches(g,!enable) && (!enable || !mismatch(g))) {
        writeValues(g,enable);
        done = matches(g,enable) && flush(g);
        if (!done) {
            writeValues(g,!enable);
            flush(g);
        }
    }
    while (open) {
        --open;
        DWORD unused;
        if (!VirtualProtect(g+pages[open],4096,old[open],&unused) &&
            !VirtualProtect(g+pages[open],4096,old[open],&unused) && api)
            api->Log(name,"Could not restore page permissions at +0x%X. Restart the game.",unsigned(pages[open]));
    }
    return done;
}

void start(const MLApi* api) {
    if (!api || !api->Log) return;
    if (api->version<5 || !supported(api)) {
        api->Log(name,"Inactive. Requires Dirt Town Windows 0.2.0 5c25db8fe242 (Steam 27290801).");
        return;
    }
    if (const DWORD bad = mismatch(api->game)) {
        api->Log(name,"Inactive. Unexpected game code at +0x%X. Disable competing player limit mods and restart.",unsigned(bad));
        return;
    }
    char slot[16] = {};
    if (api->Setting) api->Setting(name,"Test guest slot",slot,sizeof(slot));
    if ((slot[0]=='5' || slot[0]=='8') && !slot[1])
        changes[6].active = static_cast<Byte>(slot[0]-'1');
    else if (slot[0] && (slot[0]!='0' || slot[1]))
        api->Log(name,"Unknown Test guest slot. Using normal slot order.");
    if (!changeCapacity(api->game,true,api)) {
        api->Log(name,"Inactive. Could not apply all capacity changes. Restart before hosting.");
        return;
    }
    installed = api->game;
    if (changes[6].active != 1)
        api->Log(name,"TEST MODE. First guest slot %d. To restore all slots set Test guest slot = 0 and restart.",int(changes[6].active+1));
    else
        api->Log(name,"v1.0.1 active. 8 players (1 host + 7 guests). Build 27290801.");
}
} // namespace

extern "C" BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        const MLApi* api=MLBind();
        start(api);
        if (installed) GameLogs::begin(self,api);
    }
    else if (reason == DLL_PROCESS_DETACH && !reserved && installed)
        changeCapacity(installed,false,nullptr);
    return TRUE;
}
