// Included inside DirtTown8Player.cpp after the exact game build check.
// No edits to the session, machine state, graphics settings or files.
namespace GuestRendering {
using Draw = void (*)(Byte*, void*, const Byte*, void*, float, void*);
static void* nextDraw = nullptr;
static const MLApi* loader = nullptr;
static bool reported = false;
constexpr DWORD drawCall = 0x8E7870;
constexpr DWORD drawTarget = 0xC5B460;
static_assert(offsetof(MLApi, HookCall)==0x90);

// These independent checks only gate the optional rendering feature. The loader
// owns the actual call redirect and checks its original target for chaining.
constexpr Window renderWindows[] = {
    check(0x8E75D6, "\xc5\xf9\x7e\x82\x78\x08\x00\x00"),  // preset index
    check(0x8E7842, "\x4c\x8b\x46\x08\x48\x89\x6c\x24\x28"),
    check(0x8E7855, "\xc4\xc1\x7a\x2a\x80\x44\x6d\x01\x00"),
    check(0x8E7866, "\xc5\xfa\x11\x44\x24\x20\x4c\x8b\x4e\x18"),
    check(0xC5B460, "\x41\x57\xb8\x48\x20\x00\x00\x41\x56\x41\x55\x41\x54"),
    check(0xBCE8F2, "\x41\x80\xbd\xa8\x5c\x01\x00\x00"),  // multiplayer
    check(0xBCE906, "\x41\x3b\x85\xb4\x55\x01\x00"),  // local player
    check(0xCFEF44, "\x48\x8b\x87\x20\x5c\x01\x00\x48\x8b\x97\x18\x5c\x01\x00"),  // live roster
    check(0xCFEF73, "\x48\xc1\xf8\x03\x69\xc0\xcd\xcc\xcc\xcc"),  // players = span / 40
    check(0xC3760F, "\x49\x63\x87\x78\x08\x00\x00"),  // machine preset index
    check(0xC3762D, "\xc4\xc1\x7a\x10\xa4\x87\x1c\x06\x00\x00"),
    check(0xC37643, "\xc4\xc1\x7a\x10\xa4\x87\x2c\x06\x00\x00"),
    check(0xC37823, "\x41\x8b\x8c\x8f\x3c\x06\x00\x00"),
    check(0xC5C0E4, "\xc5\xfa\x10\xb4\x83\x88\x07\x00\x00"),
    check(0xC3E721, "\xc5\xfa\x10\x84\x83\x3c\x09\x00\x00"),
    check(0xC3F070, "\xc5\xfa\x10\x84\x93\x4c\x09\x00\x00"),
};

// Use the site passed to this draw. Its live roster is the same vector used
// by the game's "%d player(s)" message. Slot IDs can be sparse. No walking
// the roster, polling the log, or inferring population from the highest ID.
unsigned guestCountWithHost(const Byte* site) {
    if (!site || site[0x15CA8] != 1) return 0;
    const auto local = *reinterpret_cast<const uint32_t*>(site+0x155B4);
    if (local==0 || local>7) return 0;
    const auto first = *reinterpret_cast<const uintptr_t*>(site+0x15C18);
    const auto end = *reinterpret_cast<const uintptr_t*>(site+0x15C20);
    if (!first || (first & 7) || end<=first) return 0;
    const auto span = end-first;
    if (span<5*40 || span>8*40 || span%40) return 0;
    return static_cast<unsigned>(span/40);
}

// Four preset values per table, in Low, Medium, High, Ultra order. Only
// borrow lower-cost values from the game's own loaded Medium row. This
// leaves resolution, mirrors, ambient lighting and the global preset alone.
constexpr unsigned shadow = 0x63C;
constexpr unsigned fields[] = {
    0x61C, 0x62C, shadow, // machine.coarse_m, coarse_far_m, coarse_shadow
    0x788,                // terrain.lod_scale
    0x93C, 0x94C          // clods.reach, clods.level_density
};
constexpr unsigned fieldCount = sizeof(fields)/sizeof(fields[0]);
struct Edit { volatile uint32_t* slot; uint32_t before, during; };

unsigned reduce(Byte* renderer, Edit* edits) {
    const unsigned preset = *reinterpret_cast<const uint32_t*>(renderer+0x878);
    if (preset!=2 && preset!=3) return 0;
    unsigned n=0;
    for (unsigned field : fields) {
        auto table = reinterpret_cast<volatile uint32_t*>(renderer+field);
        const uint32_t before = table[preset], medium = table[1];
        if (field==shadow) {
            // Higher mesh index means a coarser shadow. Only levels 0..2 exist.
            if (medium>2 || medium<=before) continue;
        } else {
            // Positive, finite IEEE-754 floats sort by their unsigned bits.
            // Keep zero, invalid and already more conservative values intact.
            if (medium<0x00800000u || before>=0x7f800000u || medium>=before) continue;
        }
        edits[n++]={table+preset,before,medium};
        table[preset]=medium;
    }
    return n;
}

void draw(Byte* renderer, void* commands, const Byte* site, void* view,
          float clock, void* stats) {
    const auto original=reinterpret_cast<Draw>(nextDraw);
    const unsigned players=guestCountWithHost(site);
    Edit edits[fieldCount];
    const unsigned n=players && renderer ? reduce(renderer,edits) : 0;
    original(renderer,commands,site,view,clock,stats);
    // Restore the exact values for each frame. Respect changes made by a
    // subsequent renderer in the loader's chain during the call.
    for (unsigned j=n; j; --j) {
        const auto& e=edits[j-1];
        if (*e.slot==e.during) *e.slot=e.before;
    }
    if (reported != (n!=0)) {
        reported=n!=0;
        if (reported) loader->Log(name,"Guest detail reduction active (%u players).",players);
        else loader->Log(name,"Guest detail reduction inactive. Using normal detail.");
    }
}

void begin(const MLApi* api) {
    char value[16]={};
    if (api->Setting) api->Setting(name,"Reduce guest detail",value,sizeof(value));
    if (value[0]=='0' && !value[1]) {
        api->Log(name,"Guest detail reduction disabled in settings.");
        return;
    }
    for (const auto& w : renderWindows) {
        const volatile Byte* p=api->game+w.rva;
        for (size_t j=0; j<w.length; ++j)
            if (p[j]!=static_cast<Byte>(w.expected[j])) {
                api->Log(name,"Guest rendering unchanged. Unsupported layout at +0x%X.",unsigned(w.rva));
                return;
            }
    }
    loader=api;
    if (!api->HookCall || !api->HookCall(name,drawCall,drawTarget,
            reinterpret_cast<void*>(&draw),&nextDraw)) {
        api->Log(name,"Guest rendering unchanged. Render callback unavailable.");
        return;
    }
    api->Log(name,"Guest detail reduction ready. Automatic for High and Ultra with 5-8 players.");
}
} // namespace GuestRendering
