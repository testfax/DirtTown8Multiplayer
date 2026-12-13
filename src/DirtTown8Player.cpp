// DirtTown8Player 1.1.0. Dirt Town Mod Loader 2.4.0 SDK, Windows x64.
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
constexpr char gameId[] = "3c3449b46d64";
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
           nt->FileHeader.TimeDateStamp == 0x6B1D9278 &&
           nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
           nt->OptionalHeader.SizeOfImage == 0x21FB000 &&
           nt->OptionalHeader.AddressOfEntryPoint == 0x1420 &&
           same(g + 0x1D0A6B9, "3c3449b46d64\0" "0.2.0\0");
}

// These are the surrounding instructions of the exact supported game build.
// A mismatch anywhere prevents all changes, including cosmetic messages.
struct Window { DWORD rva; const char* expected; size_t length; };
template<size_t N>
constexpr Window check(DWORD rva, const char (&expected)[N]) {
    return {rva,expected,N-1};
}
// In the December 13 build the host selects an ID, checks for an
// existing connection and only stores the ID for a fresh join.
constexpr Window windows[] = {
    check(0xBC559A, "\x4c\x8b\x80\x68\x14\x00\x00\x48\x8b\x88\x60\x14\x00\x00\x41\xba\x01\x00\x00\x00\x66\x90\x49\x39\xc8"),  // peer list and first guest ID
    check(0xBC642E, "\x41\x83\xc2\x01\xe9\x79\xf1\xff\xff"),  // next free slot
    check(0xBC567E, "\x41\x83\xfa\x03\x7e\x09\x40\x84\xf6\x0f\x85\x3f\x53\x00\x00\x48\x8d\x84\x24\x30\x02\x00\x00\x44\x89\x54\x24\x60"),  // new join versus existing Steam link
    check(0xBC9855, "\x4d\x85\xff\x40\x0f\x94\xc6\xe9\x47\xbd\xff\xff"),  // existing peer detection
    check(0xBC9716, "\x4d\x85\xff\x0f\x84\x21\x02\x00\x00"),  // reuse the reconnect path
    check(0xBC9940, "\x44\x8b\x54\x24\x60"),  // reload the selected ID
    check(0xBC9958, "\x45\x89\x56\x08\x45\x89\xd0"),  // store the new ID
    check(0xBA1AA4, "\x44\x8b\x8c\x24\xb0\x01\x00\x00\x41\x8d\x41\xff\x83\xf8\x02\x0f\x87\x8b\x02\x00\x00\x80\xbb\xf5\x12\x00\x00\x00\x0f\x85\x1a\x03\x00\x00"),  // client welcome and rejoin
    check(0xBC4CE5, "\x41\x83\xfc\x03\x76\x15\x41\xb8\x04\x00\x00\x00\x44\x89\xe2\x48\x8d\x0d\x95\x80\x14\x01"),  // roster warning
    check(0xBCA9CC, "\xba\x04\x00\x00\x00\x48\x8d\x0d\x30\x20\x14\x01"),  // full session log
    check(0xBCA9ED, "\x48\x8b\xbc\x24\x88\x00\x00\x00\xba\x04\x00\x00\x00\x48\x89\xf9\xe8\x0e\x56\xcb\xff"),  // full session reply
    check(0xBA1D44, "\x41\xb8\x04\x00\x00\x00\x44\x89\xca\x48\x8d\x0d\x84\xa1\x16\x01"),  // client diagnostic
    check(0xF685D2, "\x48\x83\xc3\x01\x48\x83\xfb\x08\x0f\x84\x4f\x06\x00\x00"),  // eight walkers
    check(0xBC4C6F, "\x83\x7d\x00\x07\x0f\x87\xbe\x17\x00\x00"),  // roster limit
    check(0xBC6459, "\x83\x3e\x07\x77\xf2"),  // roster filter
    check(0xBC49CC, "\x83\xfa\x07\x0f\x87\x6e\x41\x00\x00"),  // peer link limit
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
    {0xBCA9CD, 4, 8}, // host capacity log
    {0xBCA9F6, 4, 8}, // session-full reply
    {0xBA1D46, 4, 8}, // client diagnostic
    {0xBC4CED, 4, 8}, // roster diagnostic
    {0xBC4CE8, 3, 7}, // warn only for IDs beyond the existing walker range
    {0xBA1AB2, 2, 6}, // unsigned guest ID minus one <= 6, including reconnect
    {0xBC55AA, 1, 1}, // first guest ID, optional private test only
    {0xBC5681, 3, 7}  // host maximum guest ID, applied last
};
constexpr DWORD pages[] = {0xBA1000,0xBC4000,0xBC5000,0xBCA000};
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

#include "GuestRendering.hpp"

void start(const MLApi* api) {
    if (!api || !api->Log) return;
    if (api->version<5 || !supported(api)) {
        api->Log(name,"Inactive. Requires Dirt Town Windows 0.2.0 3c3449b46d64 (Steam 27345207).");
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
    GuestRendering::begin(api);
    if (changes[6].active != 1)
        api->Log(name,"TEST MODE. First guest slot %d. To restore all slots set Test guest slot = 0 and restart.",int(changes[6].active+1));
    else
        api->Log(name,"v1.1.0 active. 8 players (1 host + 7 guests). Build 27345207.");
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
