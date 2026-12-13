// Startup-only discovery for Dirt Town x64. Every address here is an RVA in
// the main image. The resolver never writes game memory or calls game code.
#pragma once
namespace Compatibility {
struct Span {
    DWORD lo, hi;
    bool has(DWORD x, DWORD n=1) const {
        return x>=lo && x<hi && n<=hi-x;
    }
    bool encloses(Span s) const {return s.lo<s.hi && has(s.lo,s.hi-s.lo);}
    bool same(Span s) const {return lo==s.lo && hi==s.hi && hi>lo;}
};
struct Unique {
    DWORD x;
    void add(DWORD pos) {x=x ? ~DWORD(0) : pos;}
    DWORD get() const {return x==~DWORD(0) ? 0 : x;}
};
enum Key {Full,Welcome,Roster,Link,Reconnect,Walker,Population,Blocks,Grains,KeyCount};
constexpr const char* labels[]={
    "net: a joiner is turned away, the session holds %d players",
    "net: the host's welcome gives player %u, and a session holds %d: its game is modified",
    "net: the host's roster names player %u, and a session holds %d: its game is modified, %zu past the walkers left out",
    "net: a link says it is player %u, past the walkers; closed",
    "net: player %d dials again while its old link stands, the old link closed for the new",
    "walker_", "%s %s at tick %d, %d player(s)", "visible blocks", "ghost grains"
};
static_assert(sizeof(labels)/sizeof(labels[0])==KeyCount);
struct Layout {
    DWORD call,target,mp,local,roster,preset,table[6];
};
struct Plan {
    DWORD site[8]; // full log, full reply, welcome, roster log, warning, guest, first, host
    Span host,client,walkers;
    Layout render;
};
struct Image {
    const Byte* g;
    Span text, data, pdata;
    Unique strings[KeyCount], refs[KeyCount], drawSetup, shadowUse, clodUse;
    DWORD u32(DWORD a) const {
        return DWORD(g[a]) | DWORD(g[a+1])<<8 | DWORD(g[a+2])<<16 | DWORD(g[a+3])<<24;
    }
    DWORD rel(DWORD operand) const {
        // All images accepted below are smaller than 512 MiB. An out-of-range
        // displacement must not wrap back into an accepted range.
        int64_t dst=int64_t(operand)+4+int32_t(u32(operand));
        return (dst>0 && dst<=0x20000000) ? DWORD(dst) : 0;
    }
    template<size_t N>
    bool is(DWORD x,const char (&bytes)[N]) const {
        if(!text.has(x,N-1))return false;
        for(size_t j=0;j<N-1;++j)if(g[x+j]!=Byte(bytes[j]))return false;
        return true;
    }
    template<size_t N>
    DWORD one(Span where,const char (&bytes)[N]) const {
        if(!text.encloses(where))return 0;
        Unique u{};
        for(DWORD x=where.lo; where.has(x,N-1); ++x)
            if(g[x]==Byte(bytes[0]) && is(x,bytes))u.add(x);
        return u.get();
    }
    Span function(DWORD addr) const {
        if(!text.has(addr))return {};
        DWORD lo=0,hi=(pdata.hi-pdata.lo)/12;
        while(lo<hi) {
            DWORD mid=(lo+hi)/2, p=pdata.lo+mid*12;
            Span f{u32(p),u32(p+4)};
            if(addr<f.lo)hi=mid;
            else if(addr>=f.hi)lo=mid+1;
            else if(text.encloses(f) && f.hi-f.lo<=0x100000)return f;
            else return {};
        }
        return {};
    }
    bool readable(DWORD x,DWORD n) const {
        uintptr_t p=reinterpret_cast<uintptr_t>(g+x), end=p+n;
        while(p<end){
            MEMORY_BASIC_INFORMATION mi;
            if(!VirtualQuery(reinterpret_cast<const void*>(p),&mi,sizeof(mi)) ||
               mi.AllocationBase!=g || mi.State!=MEM_COMMIT ||
               (mi.Protect&(PAGE_NOACCESS|PAGE_GUARD|PAGE_EXECUTE)))return false;
            const uintptr_t next=reinterpret_cast<uintptr_t>(mi.BaseAddress)+mi.RegionSize;
            if(next<=p)return false;
            p=next;
        }
        return true;
    }
    bool open(const Byte* game) {
        g=game;
        if(!g || !readable(0,4096) || g[0]!='M' || g[1]!='Z')return false;
        DWORD off=u32(0x3c);
        if(off<64 || off>4096-sizeof(IMAGE_NT_HEADERS64) || (off&3))return false;
        const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(g+off);
        const auto& file=nt->FileHeader;
        const auto& opt=nt->OptionalHeader;
        if(nt->Signature!=IMAGE_NT_SIGNATURE || file.Machine!=IMAGE_FILE_MACHINE_AMD64 ||
           opt.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC || file.SizeOfOptionalHeader!=sizeof(opt) ||
           opt.SizeOfImage<0x100000 || opt.SizeOfImage>0x20000000 ||
           opt.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_EXCEPTION ||
           off+sizeof(*nt)+file.NumberOfSections*sizeof(IMAGE_SECTION_HEADER)>4096)return false;
        auto* s=reinterpret_cast<const IMAGE_SECTION_HEADER*>(nt+1);
        const auto& table=opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if(table.Size<12 || table.Size%12 || table.Size>0x800000)return false;
        Span image{0x1000,opt.SizeOfImage};
        for(unsigned i=0;i<file.NumberOfSections;++i,++s) {
            const DWORD start=s->VirtualAddress, n=s->Misc.VirtualSize;
            if(!n)continue;
            if(!image.has(start,n))return false;
            Span part{start,start+n};
            if(!(s->Characteristics&IMAGE_SCN_MEM_READ))continue;
            if(same(s->Name,".text\0") && (s->Characteristics&IMAGE_SCN_MEM_EXECUTE)){
                if(text.hi)return false;
                text=part;
            } else if(same(s->Name,".rdata\0")) {
                if(data.hi)return false;
                data=part;
            } else if(part.has(table.VirtualAddress,table.Size)) {
                if(pdata.hi)return false;
                pdata={table.VirtualAddress,table.VirtualAddress+table.Size};
            }
        }
        return text.has(opt.AddressOfEntryPoint) && text.has(text.lo,256) &&
            data.has(data.lo,256) && pdata.lo && text.hi<=data.lo && data.hi<=pdata.lo &&
            readable(text.lo,text.hi-text.lo) && readable(data.lo,data.hi-data.lo) &&
            readable(pdata.lo,table.Size);
    }
    bool label(DWORD x,const char* s) const {
        for(;x<data.hi;++x,++s) {
            if(g[x]!=Byte(*s))return false;
            if(!*s)return true;
        }
        return false;
    }
    bool identity(DWORD x,const char* id) const {
        for(unsigned j=0;j<12;++j)if(g[x+j]!=Byte(id[j]))return false;
        if(g[x+12])return false;
        // The game logs its own build as <id> NUL <version> NUL <format>.
        DWORD y=x+13;
        while(y<x+40 && ((g[y]>='0' && g[y]<='9') || g[y]=='.'))++y;
        return y>x+13 && y<x+40 && !g[y] && label(y+1,"%s %s (%s)\n");
    }
    bool index(const char* id) {
        if(!id)return false;
        for(unsigned j=0;j<12;++j)
            if(!(id[j]>='0' && id[j]<='9') && !(id[j]>='a' && id[j]<='f'))return false;
        if(id[12])return false;
        Unique build{};
        for(DWORD x=data.lo;x<data.hi;++x) {
            const Byte c=g[x];
            if(c==Byte(id[0]) && data.has(x,41) && identity(x,id))build.add(x);
            if(c!='n' && c!='w' && c!='%' && c!='v' && c!='g')continue;
            for(unsigned k=0;k<KeyCount;++k)
                if(c==Byte(labels[k][0]) && label(x,labels[k]))strings[k].add(x);
        }
        if(!build.get())return false;
        for(unsigned k=Full;k<=Walker;++k)if(!strings[k].get())return false;
        // One linear code pass. Index only RIP-relative LEAs into .rdata
        // plus three rendering signatures. Resolve the rest inside the
        // enclosing x64 runtime-function records, never by proximity alone.
        for(DWORD x=text.lo;x+9<=text.hi;++x) {
            const Byte c=g[x];
            if(c==0x48 || c==0x4c) {
                if(g[x+1]==0x8d && (g[x+2]&0xc7)==5) {
                    DWORD t=rel(x+3);
                    if(!data.has(t))continue;
                    for(unsigned k=0;k<KeyCount;++k)if(t==strings[k].get())refs[k].add(x);
                } else if(c==0x4c && is(x,"\x4c\x8b\x46\x08\x48\x89\x6c\x24\x28"))drawSetup.add(x);
            } else if(c==0x41 && is(x,"\x41\x8b\x8c\x8f") && is(x-7,"\x49\x63\x8f"))shadowUse.add(x);
            else if(c==0xc5 && is(x,"\xc5\xfa\x10\x84\x93") &&
                    (u32(x+5)==0x944 || u32(x+5)==0x94c))clodUse.add(x);
        }
        for(unsigned k=Full;k<=Walker;++k)if(!refs[k].get())return false;
        return true;
    }
    DWORD at(Key k) const {return refs[k].get();}
    bool logger(DWORD a,DWORD target) const {
        return is(a,"\xe8") && text.has(a,5) && rel(a+1)==target;
    }
    bool slotLoop(Plan& p,bool modern,DWORD full) const;
    bool capacity(Plan& p) const;
    bool rendering(const Plan& p, Layout& layout) const;
};

// Two variants of the host allocator. The older loop stores a candidate in
// the peer immediately. The other keeps it in r10d across the slot search,
// allowing an existing connection to rejoin even when no fresh IDs remain.
inline bool Image::slotLoop(Plan& p,bool modern,DWORD full) const {
    const Span f=p.host;
    const DWORD start=modern ?
        one(f,"\x41\xba\x01\0\0\0\x66\x90\x49\x39\xc8\x0f\x84") :
        one(f,"\x41\xb8\x01\0\0\0\x45\x89\x46\x08\x48\x39\xca\x0f\x84");
    const DWORD inc=modern ? one(f,"\x41\x83\xc2\x01\xe9") : one(f,"\x41\x83\xc0\x01\xe9");
    if(!f.has(start-14,32) || !f.has(inc,9) || rel(inc+5)!=start+(modern?8:6) ||
       !is(start-7,"\x48\x8b\x88"))return false;
    const DWORD a=u32(start-11), b=u32(start-4);
    if(a<8 || b<8 || a>0x10000 || b>0x10000 || ((a|b)&7))return false;
    if(modern ? (!is(start-14,"\x4c\x8b\x80") || a!=b+8)
              : (!is(start-14,"\x48\x8b\x90") || b!=a+8))return false;
    const DWORD empty=rel(start+(modern?13:15));
    if(!f.has(empty,40) || empty<start+32 || empty>start+1024)return false;
    // All seven unrolled comparisons must test the peer's ID at +8 and
    // branch back through the same increment, skipping the joining peer.
    unsigned compares=0;
    for(DWORD x=start+18;x+10<=empty;++x) {
        if(g[x]!=0x44 || g[x+1]!=0x39 || g[x+2]!=(modern?0x50:0x40))continue;
        if(!is(x+3,"\x08\x0f\x84") || rel(x+6)!=inc || !is(x-2,"\x74\x0a") ||
           !is(x-5,"\x49\x39\xc6"))return false;
        ++compares;
    }
    if(compares!=7)return false;
    const DWORD rejoin=at(Reconnect);
    if(modern){
        if(!is(empty,"\x41\x83\xfa\x03\x7e\x09\x40\x84\xf6\x0f\x85") ||
           rel(empty+11)!=full || !is(empty+15,"\x48\x8d\x84\x24") ||
           !is(empty+23,"\x44\x89\x54\x24"))return false;
        const DWORD match=one(f,"\x4d\x85\xff\x40\x0f\x94\xc6\xe9");
        if(!f.has(match,12) || rel(match+8)!=start || !f.has(rejoin-13,13) ||
           !is(rejoin-13,"\x4d\x85\xff\x0f\x84") || !is(rejoin-4,"\x41\x8b\x57\x08"))return false;
        const DWORD store=rel(rejoin-8);
        if(!f.has(store,34) || !is(store,"\x44\x8b\x54\x24") || g[store+4]!=g[empty+27] ||
           !is(store+24,"\x45\x89\x56\x08\x45\x89\xd0"))return false;
    } else {
        if(!is(empty,"\x4c\x8d\xa4\x24") || !is(empty+8,"\x41\x83\xf8\x03\x0f\x8f") ||
           rel(empty+14)!=full || !f.has(rejoin-12,12) || !is(rejoin-12,"\x49\x3b\xb4\xcd") ||
           !is(rejoin-2,"\x89\xc2"))return false;
    }
    p.site[6]=start+2;
    p.site[7]=empty+(modern?3:11);
    return true;
}
inline bool Image::capacity(Plan& p) const {
    const DWORD full=at(Full)-5, ro=at(Roster)-15, link=at(Link), re=at(Reconnect);
    p.host=function(at(Full));
    p.client=function(at(Welcome));
    p.walkers=function(at(Walker));
    const Span f=p.host, c=p.client, w=p.walkers;
    if(!f.has(full,56) || !f.has(ro,27) || !f.has(link,12) || !f.has(re,20) ||
       !c.has(at(Welcome)-9,23) || !w.has(at(Walker),7) ||
       f.same(c) || f.same(w) || c.same(w))return false;
    for(unsigned k=Full;k<=Reconnect;++k)if(!is(at(Key(k)),"\x48\x8d\x0d"))return false;
    if(!is(at(Walker),"\x4c\x8d\x0d"))return false;
    const DWORD count=one(w,"\x48\x83\xc3\x01\x48\x83\xfb\x08\x0f\x84");
    if(!w.has(count,14) || count<=at(Walker) || count-at(Walker)>512 ||
       !w.has(rel(count+10)) || rel(count+10)<=count+14)return false;

    // All the network messages must use the same logging function.
    if(!is(full,"\xba\x04\0\0\0") || !is(ro,"\x41\x83\xfc\x03\x76\x15\x41\xb8\x04\0\0\0\x44\x89\xe2") ||
       !is(ro+22,"\xe8"))return false;
    const DWORD log=rel(ro+23);
    if(!text.has(log) || !logger(re+15,log) || !logger(link+7,log) || !logger(at(Welcome)+7,log))return false;
    const bool modern=is(full+12,"\x48\x8d\xac\x24");
    const DWORD logCall=full+(modern?28:12);
    const DWORD reply=full+(modern?41:33);
    if(!logger(logCall,log) || !is(logCall+5,"\x48\x8b\xbc\x24") ||
       (!modern && !is(full+25,"\x41\xc7\x46\x08\xff\xff\xff\xff")) ||
       !is(reply,"\xba\x04\0\0\0\x48\x89\xf9\xe8") || !text.has(rel(reply+9)))return false;

    // Roster filtering and link validation are safety limits, never edits.
    const DWORD first=one(f,"\x83\x7d\0\x07\x0f\x87");
    const DWORD filter=one(f,"\x83\x3e\x07\x77");
    if(!f.has(first,23) || !f.has(filter,5) || first>=ro || ro-first>512 ||
       !is(first+10,"\x48\x8d\x5d\x78\x83\x3b\x07\x0f\x87"))return false;
    const DWORD skip=rel(first+6);
    if(!f.has(skip,16) || rel(first+19)!=skip || filter<=skip || filter-skip>512 ||
       !is(skip+3,"\x0f\x84") || rel(skip+5)!=ro-3 || !is(ro-3,"\x45\x31\xc9"))return false;
    unsigned checks=0, links=0;
    for(DWORD x=f.lo+4;x+10<=f.hi;++x){
        if(is(x,"\x0f\x87") && rel(x+2)==skip){
            if(checks==0 ? !is(x-4,"\x83\x7d\0\x07") :
               checks==4 ? !is(x-3,"\x83\x38\x07") :
               checks==6 ? (x<f.lo+7 || !is(x-7,"\x83\xb8\xf0\0\0\0\x07")) :
                           !is(x-3,"\x83\x3b\x07"))return false;
            ++checks;
        }
        if(is(x,"\x83\xfa\x07\x0f\x87") && rel(x+5)==link)++links;
    }
    if(checks!=7 || links!=1)return false;

    // Validate both sides of the welcome. IDs outside 1..3 go to the
    // exact diagnostic. Accepted IDs branch separately for reconnect.
    const DWORD bad=at(Welcome)-(modern?9:8);
    if(!(modern ? is(bad,"\x41\xb8\x04\0\0\0\x44\x89\xca") :
                  is(bad,"\x41\xb8\x04\0\0\0\x89\xf2")))return false;
    const DWORD dec=modern ? one(c,"\x41\x8d\x41\xff\x83\xf8\x02\x0f\x87") :
                             one(c,"\x8d\x46\xff\x83\xf8\x02\x0f\x87");
    const DWORD cap=dec+(modern?6:5);
    if(!dec || !c.has(dec-8,40) || !c.has(cap,21) || rel(cap+3)!=bad ||
       !(modern ? is(dec-8,"\x44\x8b\x8c\x24") : is(dec-7,"\x8b\xb4\x24")) ||
       !is(cap+7,"\x80\xbb") || !is(cap+13,"\0\x0f\x85") || !c.has(rel(cap+16)) ||
       rel(cap+16)==bad || rel(cap+16)==cap+20)return false;
    // The normal path must store the validated player ID. Reconnect
    // must refer to the same connection object and its flag at +0x25.
    const DWORD normal=cap+20, retry=rel(cap+16);
    const DWORD conn=normal+(modern?24:23);
    if(!c.has(normal,31) || !c.has(retry,16) ||
       !is(normal,"\xc5\xf9\x6e\xb4\x24") || !is(normal+9,"\x48\x8b\x84\x24") ||
       !(modern ? is(normal+17,"\x44\x89\x8b") : is(normal+17,"\x89\xb3")) ||
       !is(conn,"\x48\x8d\x8b") || !is(retry,"\x48\x8d\x93") ||
       !is(retry+7,"\x48\x8d\x8c\x24") || u32(conn+3)!=u32(retry+3) ||
       u32(conn+3)>0x100000 || u32(conn+3)+0x25!=u32(cap+9) ||
       u32(normal+5)!=u32(dec-4)+4)return false;
    if(!slotLoop(p,modern,full))return false;
    p.site[0]=full+1; p.site[1]=reply+1; p.site[2]=bad+2;
    p.site[3]=ro+8; p.site[4]=ro+3; p.site[5]=cap;
    for(unsigned j=0;j<8;++j){
        if(!(j==2 || j==5 ? c:f).has(p.site[j]))return false;
        for(unsigned k=0;k<j;++k)if(p.site[k]==p.site[j])return false;
    }
    return true;
}

// Rendering is optional. Derive the draw call from its argument setup and
// the world renderer from two rendering labels, even if another mod has
// already registered this call. Only Mod Loader can authorize chaining.
inline bool Image::rendering(const Plan& p, Layout& out) const {
    DWORD args=drawSetup.get(), sh=shadowUse.get(), cl=clodUse.get();
    Span caller=function(args), world=function(at(Blocks)), machines=function(sh);
    Span clods=function(cl), roster=function(at(Population));
    if(!caller.has(args,51) || !world.has(at(Grains)) || !machines.has(sh-7,15) ||
       !clods.has(cl,9) || !roster.has(at(Population)))return false;
    if(!is(args+9,"\xc5\xf8\x57\xc0\x48\x89\xfa\x48\x89\xd9\xc4\xc1\x7a\x2a\x80") ||
       !is(args+28,"\xc5\xfa\x5e\x05") ||
       !is(args+36,"\xc5\xfa\x11\x44\x24\x20\x4c\x8b\x4e\x18\xe8") ||
       !is(world.lo,"\x41\x57\xb8\x48\x20\0\0\x41\x56\x41\x55\x41\x54"))return false;
    unsigned machineCalls=0, clodCalls=0;
    for(DWORD x=world.lo;x+5<=world.hi;++x)if(g[x]==0xe8) {
        const DWORD target=rel(x+1);
        machineCalls+=target==machines.lo;
        clodCalls+=target==clods.lo;
    }
    if(!machineCalls || !clodCalls)return false;
    const DWORD preset=one(caller,"\xc5\xf9\x7e\x82");
    const DWORD index=one(machines,"\x49\x63\x87");
    const DWORD terrain=one(world,"\xc5\xfa\x10\xb4\x83");
    const DWORD reach=one(clods,"\xc5\xfa\x10\x84\x83");
    if(!caller.has(preset,8) || !machines.has(index,70) ||
       !world.has(terrain,9) || !clods.has(reach,9))return false;
    out.preset=u32(preset+4);
    if(out.preset!=u32(index+3) || out.preset!=u32(sh-4))return false;
    const bool newer=out.preset==0x878;
    if(!newer && out.preset!=0x870)return false;
    const DWORD shift=newer?8:0;
    // Each table has four entries. Confirm that the renderer loads both
    // distance tables, the selected shadow row, terrain and both clod rows.
    if(newer){
        if(!is(index+30,"\xc4\xc1\x7a\x10\xa4\x87\x1c\x06\0\0") ||
           !is(index+52,"\xc4\xc1\x7a\x10\xa4\x87\x2c\x06\0\0"))return false;
    }else if(!is(index+30,"\x48\x05\x80\x01\0\0\xc4\xc1\x7a\x10\x64\x87\x14") ||
             !is(index+55,"\xc4\xc1\x7a\x10\x64\x87\x24"))return false;
    if(u32(sh+4)!=0x634+shift || u32(terrain+5)!=0x780+shift ||
       u32(reach+5)!=0x934+shift || u32(cl+5)!=0x944+shift)return false;
    const DWORD defaults[]={0x614,0x624,0x634,0x780,0x934,0x944};
    for(unsigned k=0;k<6;++k)out.table[k]=defaults[k]+shift;

    const DWORD role=one(p.host,"\0\x74\x95\x89\xfa\x4c\x89\xe9\xe8");
    if(!p.host.has(role-7,27) || !is(role-7,"\x41\x80\xbd") ||
       !is(role+13,"\x41\x3b\x85"))return false;
    out.mp=u32(role-4);
    out.local=u32(role+16);
    // Validate the population calculation (40 bytes per player) against
    // the same vector that is loaded while processing the host's roster.
    const DWORD log=at(Population);
    const DWORD math=one(roster,"\x48\x29\xd0\x4c\x8b\x97");
    if(!math || !roster.has(math-23,57) || math>=log || log-math>256)return false;
    const DWORD vec=math-23;
    if(!is(vec,"\x48\x8b\x87") || !is(vec+7,"\x48\x8b\x97") ||
       !is(vec+14,"\x48\x39\xc2\x0f\x84") || !is(vec+23,"\x48\x29\xd0") ||
       !is(vec+47,"\x48\xc1\xf8\x03\x69\xc0\xcd\xcc\xcc\xcc"))return false;
    out.roster=u32(vec+10);
    const DWORD member=at(Roster)+28;
    if(!p.host.has(member,9) || !is(member,"\xc4\xc1\x7a\x6f\x85") ||
       u32(member+5)!=out.roster || u32(vec+3)!=out.roster+8 ||
       out.mp!=out.roster+0x90 || u32(args+24)!=out.roster+0x112c)return false;
    // Never infer unfamiliar offsets into a live game object.
    if(newer ? (out.roster!=0x15c18 || out.local!=0x155b4) :
               (out.roster!=0x16278 || out.local!=0x15c14))return false;
    out.call=args+46;
    out.target=world.lo;
    return true;
}
} // namespace Compatibility
