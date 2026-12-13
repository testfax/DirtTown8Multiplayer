// Included inside DirtTown8Player.cpp after multiplayer layout detection.
// No edits to the session, machine state, graphics settings or files.
namespace GuestRendering {
using Draw = void (*)(Byte*, void*, const Byte*, void*, float, void*);
static void* nextDraw = nullptr;
static const MLApi* loader = nullptr;
static bool reported = false;
static_assert(offsetof(MLApi, HookCall)==0x90);
static auto& layout=plan.render;

// Use the site passed to this draw. Its live roster is the same vector used
// by the game's "%d player(s)" message. Slot IDs can be sparse. No walking
// the roster, polling the log, or inferring population from the highest ID.
unsigned guestCountWithHost(const Byte* site) {
    if (!site || site[layout.mp] != 1) return 0;
    const auto local = *reinterpret_cast<const uint32_t*>(site+layout.local);
    if (local==0 || local>7) return 0;
    const auto first = *reinterpret_cast<const uintptr_t*>(site+layout.roster);
    const auto end = *reinterpret_cast<const uintptr_t*>(site+layout.roster+8);
    if (!first || (first & 7) || end<=first) return 0;
    const auto span = end-first;
    if (span<5*40 || span>8*40 || span%40) return 0;
    return static_cast<unsigned>(span/40);
}

// Four preset values per table, in Low, Medium, High, Ultra order. Only
// borrow lower-cost values from the game's own loaded Medium row. This
// leaves resolution, mirrors, ambient lighting and the global preset alone.
constexpr unsigned fieldCount = sizeof(layout.table)/sizeof(layout.table[0]);
struct Edit { volatile uint32_t* slot; uint32_t before, during; };

unsigned reduce(Byte* renderer, Edit* edits) {
    const unsigned preset = *reinterpret_cast<const uint32_t*>(renderer+layout.preset);
    if (preset!=2 && preset!=3) return 0;
    unsigned n=0;
    for (unsigned field : layout.table) {
        auto table = reinterpret_cast<volatile uint32_t*>(renderer+field);
        const uint32_t before = table[preset], medium = table[1];
        if (field==layout.table[2]) {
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
    if(!image.rendering(plan,layout)) {
        api->Log(name,"Guest rendering unchanged. Unverified draw or roster layout. Eight-player support remains active.");
        return;
    }
    loader=api;
    if (!api->HookCall || !api->HookCall(name,layout.call,layout.target,
            reinterpret_cast<void*>(&draw),&nextDraw)) {
        api->Log(name,"Guest rendering unchanged. Render callback unavailable.");
        return;
    }
    api->Log(name,"Guest detail reduction ready. Automatic for High and Ultra with 5-8 players.");
}
} // namespace GuestRendering
