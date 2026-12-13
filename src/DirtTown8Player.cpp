// DirtTown8Player 2.0.0. Dirt Town Mod Loader 2.4.0 SDK, Windows x64.
// Discovers and validates the running game layout once at startup.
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

#include "Compatibility.hpp"

static Compatibility::Image image{};
static Compatibility::Plan plan{};
struct Change { DWORD rva; Byte stock, active; };
constexpr unsigned changeCount=8;
Change changes[changeCount] = {
    {0,4,8}, {0,4,8}, {0,4,8}, {0,4,8}, // full log/reply, welcome and roster messages
    {0,3,7}, // roster warning
    {0,2,6}, // guest ID minus one
    {0,1,1}, // first guest, changed only for private test slots
    {0,3,7}  // host maximum guest ID, applied last
};
DWORD pages[changeCount];
unsigned pageCount=0;

bool prepare() {
    if(!image.capacity(plan))return false;
    for(unsigned i=0;i<changeCount;++i){
        const DWORD rva=plan.site[i];
        if(image.g[rva]!=changes[i].stock)return false;
        changes[i].rva=rva;
        DWORD page=rva&~DWORD(4095);
        unsigned j=0;
        while(j<pageCount && pages[j]!=page)++j;
        if(j==pageCount)pages[pageCount++]=page;
    }
    return true;
}
// Repeat the small, function-local checks after page acquisition. No
// writing on mismatch, even when only the wording of a full reply changed.
bool stillValid() {
    for(unsigned k=0;k<=Compatibility::Walker;++k){
        const DWORD addr=image.at(Compatibility::Key(k));
        if(image.rel(addr+3)!=image.strings[k].get() ||
           !image.label(image.strings[k].get(),Compatibility::labels[k]))return false;
    }
    Compatibility::Plan now;
    if(!image.capacity(now))return false;
    for(unsigned i=0;i<changeCount;++i)if(now.site[i]!=changes[i].rva)return false;
    return true;
}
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
    for (unsigned j=0;j<pageCount;++j)
        if (!FlushInstructionCache(GetCurrentProcess(),g+pages[j],4096)) ok=false;
    return ok;
}
bool changeCapacity(Byte* g, bool enable, const MLApi* api) {
    DWORD old[changeCount];
    unsigned open=0;
    for (; open<pageCount; ++open) {
        if (!VirtualProtect(g+pages[open],4096,PAGE_EXECUTE_READWRITE,&old[open])) break;
    }
    bool done=false;
    if (open==pageCount && matches(g,!enable) && (!enable || stillValid())) {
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
    if (api->version<5 || !api->game ||
        api->game!=reinterpret_cast<Byte*>(GetModuleHandleW(nullptr)) || !image.open(api->game)) {
        api->Log(name,"Inactive. Need loader API 5 and a readable Dirt Town x64 image.");
        return;
    }
    if(!image.index(api->game_id)){
        api->Log(name,"Inactive. Could not verify the build identity or locate unique multiplayer messages. No changes made.");
        return;
    }
    if(!prepare()){
        api->Log(name,"Inactive. Unrecognized slot, roster, reconnect or walker logic for %s. No changes made.",api->game_id);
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
        api->Log(name,"v2.0.0 active. 8 players (1 host + 7 guests). Game %s.",api->game_id);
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
