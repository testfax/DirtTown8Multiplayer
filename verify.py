"""Run DirtTown8Player's compiled entry point and startup compatibility checks offline.
Use python verify.py --package PATH_TO_ZIP_OR_MOD_FOLDER with Python 3.11+ to check a distribution or install.
Full emulation needs Python 3.10+, pefile, unicorn 2.1.x, the Windows game and Mod Loader 2.4.0 or 3.0.0.
Run with python verify.py PATH_TO_DIRTTOWN_EXE PATH_TO_VERSION_DLL
Only reads local files. Windows calls, settings, HookCall and the downstream draw are simulated.
"""
from pathlib import Path
from hashlib import sha256
from struct import pack, unpack
import sys
from zipfile import ZipFile

RELEASE = '2.0.0'
GAME_ID = 'any'
DLL = 'DirtTown8Player.dll'
FOLDER = 'mods/DirtTown8Player/'

def check_pair(manifest_bytes, binary):
    import tomllib
    mod = tomllib.loads(manifest_bytes.decode('utf-8-sig'))
    if mod.get('game') != [GAME_ID]:
        raise ValueError(f"mod.toml targets {mod.get('game')}, expected {GAME_ID}. Replace mod.toml and {DLL} together.")
    if mod.get('version') != RELEASE or mod.get('name') != 'DirtTown8Player' or mod.get('enabled') is not True:
        raise ValueError(f"Expected the enabled DirtTown8Player {RELEASE} manifest.")
    markers = (f"v{RELEASE} active. 8 players".encode(), b'net: the host\'s welcome gives player %u', b'net: a joiner is turned away, the session holds %d players')
    if binary[:2] != b'MZ' or any(marker not in binary for marker in markers):
        raise ValueError(f"{DLL} does not match mod.toml. Replace both files with the {RELEASE} pair.")

def check_package(path):
    if path.is_dir():
        # Accept the game root, its mods directory or the extracted mod itself.
        folder = path
        if (path / 'mods').is_dir():
            folder = path / FOLDER
        elif (path / 'DirtTown8Player').is_dir():
            folder = path / 'DirtTown8Player'
        check_pair((folder / 'mod.toml').read_bytes(), (folder / DLL).read_bytes())
    else:
        with ZipFile(path) as archive:
            entries = [i.filename.replace(chr(92), '/') for i in archive.infolist() if not i.is_dir()]
            if sorted(entries) != sorted([FOLDER+'mod.toml', FOLDER+DLL]):
                raise ValueError('Expected only the manifest and DLL in mods/DirtTown8Player/.')
            data = {i.filename.replace(chr(92), '/'):archive.read(i) for i in archive.infolist() if not i.is_dir()}
            check_pair(data[FOLDER+'mod.toml'], data[FOLDER+DLL])

if sys.argv[1:2] == ['--package']:
    from zipfile import BadZipFile
    if len(sys.argv) != 3:
        sys.exit('Usage: python verify.py --package PATH_TO_ZIP_OR_MOD_FOLDER')
    try:
        check_package(Path(sys.argv[2]))
    except (ValueError, OSError, BadZipFile) as err:
        sys.exit(f'Package verification failed. {err}')
    print(f'DirtTown8Player {RELEASE} package verified. Build detection runs at startup.')
    sys.exit(0)

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_ALL
from unicorn.x86_const import (UC_X86_REG_RAX as AX, UC_X86_REG_RBX as BX, UC_X86_REG_RCX as CX,
    UC_X86_REG_RDX as DX, UC_X86_REG_R8 as R8, UC_X86_REG_R9 as R9, UC_X86_REG_R12 as R12,
    UC_X86_REG_R13 as R13, UC_X86_REG_R14 as R14, UC_X86_REG_R15 as R15,
    UC_X86_REG_RSI as SI, UC_X86_REG_RDI as DI, UC_X86_REG_RSP as SP, UC_X86_REG_RIP as IP)
root=Path(__file__).resolve().parent
module=root/'mods/DirtTown8Player/DirtTown8Player.dll'
game,loader=map(Path,sys.argv[1:3])
# Fixture information is used only by the test harness. The mod does not
# consume any of these addresses, build IDs, or original executables.
game_id={
    '7591b6ba38a780c349a2e4f73e5a85c415ec5369a78e1aa24fbd988fd9fdc481':'3c3449b46d64',
    '669f09a3627b38e7ca06119b6f39a6220142ea0dd7d417cf2765d531291c73e1':'5c25db8fe242',
}[sha256(game.read_bytes()).hexdigest()]
modern=game_id=='3c3449b46d64'
print('Testing game',game_id)
api_rva={
    '4a2563fe027e668fec244db45d37be26f2847be96d38b2cd0392b3ca8ff88898':0x16e660,
    'ce13aaddde44c0ee79f58e6cb72c685b01d273b8062be37c399cf0067ddf47d5':0x142d20,
}[sha256(loader.read_bytes()).hexdigest()]
gpe=pefile.PE(str(game),fast_load=True)
lpe=pefile.PE(str(loader))
dll=pefile.PE(str(module))
manifest=(module.parent/'mod.toml').read_text(encoding='utf-8').splitlines()
assert f'version = "{RELEASE}"' in manifest and f'game = ["{GAME_ID}"]' in manifest
if sys.version_info >= (3,11):
    check_package(module.parent)
    if (root/'DirtTown8Player.zip').is_file():
        check_package(root/'DirtTown8Player.zip')
        with ZipFile(root/'DirtTown8Player.zip') as z:
            for entry in z.infolist():
                if not entry.is_dir():
                    assert (root/entry.filename.replace(chr(92), '/')).read_bytes()==z.read(entry)
version=dll.VS_FIXEDFILEINFO[0]
assert version.FileVersionMS==version.ProductVersionMS==0x20000
assert version.FileVersionLS==version.ProductVersionLS==0
assert dll.FILE_HEADER.Machine==0x8664
G=0x145000000
L=lpe.OPTIONAL_HEADER.ImageBase
D=0x1a1000000
A=0x22000000
S=A+0x30000
RETURN=A+0x900
X=A+0x40000
API=L+api_rva
api_fn=L+next(s.address for s in lpe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'ModLoaderApi')
imports={x.name.decode():x.address-dll.OPTIONAL_HEADER.ImageBase for i in dll.DIRECTORY_ENTRY_IMPORT for x in i.imports}
assert set(imports)=={'VirtualQuery','FlushInstructionCache','GetModuleFileNameW','VirtualProtect','GetCurrentProcess','GetModuleHandleW','GetProcAddress',
    'GetProcessTimes','GetModuleHandleExW','CreateThread','CloseHandle','GetEnvironmentVariableW','CreateFileW',
    'GetFileAttributesW','GetFileInformationByHandle','GetLastError','SetFilePointerEx',
    'ReadFile','WriteFile','SetEndOfFile','Sleep'}
dll.relocate_image(D)
dmem=dll.get_memory_mapped_image()
gmem=gpe.get_memory_mapped_image(max_virtual_address=0x4000000)
lmem=lpe.get_memory_mapped_image()
if modern:
    pages={0xba1000,0xbc4000,0xbc5000,0xbca000}
    edits={0xbca9cd:8,0xbca9f6:8,0xba1d46:8,0xbc4ced:8,0xbc4ce8:7,0xba1ab2:6,0xbc5681:7}
    first_id=0xbc55aa
    draw,world=0x8e7870,0xc5b460
    roster,mp_offset,local_offset,preset_offset=0x15c18,0x15ca8,0x155b4,0x878
else:
    pages={0xb2e000,0xb2f000,0xb51000,0xb56000}
    edits={0xb5684d:8,0xb5686e:8,0xb2f21a:8,0xb51a8f:8,0xb51a8a:7,0xb2ee90:6,0xb5110b:7}
    first_id=0xb5102a
    draw,world=0x87fa10,0xbe7b20
    roster,mp_offset,local_offset,preset_offset=0x16278,0x16308,0x15c14,0x870
u=Uc(UC_ARCH_X86,UC_MODE_64)
wr=u.mem_write
rd=u.mem_read
reg=u.reg_read
put=u.reg_write
def q(n):return pack('<Q',n)
def i(n):return pack('<I',n)
def readstr(a):return bytes(rd(a,196)).split(b'\x00')[0].decode()
def readwide(a):return bytes(rd(a,256)).decode('utf-16le','ignore').split('\0')[0]
for start,pe,data in ((G,gpe,gmem),(D,dll,dmem),(L,lpe,lmem)):
    u.mem_map(start,pe.OPTIONAL_HEADER.SizeOfImage)
    wr(start,data)
u.mem_protect(G,gpe.OPTIONAL_HEADER.SizeOfImage,UC_PROT_READ|UC_PROT_EXEC)
u.mem_map(A,0x80000)
opened=set()
logs=[]
stubs={A+0x10*j:key for j,key in enumerate([*imports,'Log','Setting','HookCall','Draw'])}
hook=[None]
reduce_detail='1'
observed=[]
view=0x33000000
site=0x33010000
u.mem_map(view,0x10000)
u.mem_map(site,0x20000,UC_PROT_READ)

for addr in stubs:wr(addr,b'\xc3')
exe_path='C:\\Games\\Dirt Town\\dirttown.exe'
dll_path='C:\\Games\\Dirt Town\\mods\\DirtTown8Player\\DirtTown8Player.dll'
appdata='C:\\Users\\Tést\\AppData\\Roaming'
live=appdata+'\\Dirt Town\\dirttown.log'
prev=live.replace('.log','.prev.log')
out=dll_path.replace('DirtTown8Player.dll','dirttown.log')
outprev=out.replace('.log','.prev.log')
worker=[None]
last_err=[0]
written=[0]
files={}
handles={}
blocked=set()
counter=[1]
launch_time=1000
resume=[None]
truncations=[]
def newfile(path,data):
    counter[0]+=1
    files[path]=[counter[0],bytearray(data),launch_time,1]
def stub(uc,addr,size,user):
    function=stubs[addr]
    a,b,c,d=(reg(r) for r in (CX,DX,R8,R9))
    result=1
    if function=='GetModuleFileNameW':
        assert a in (0,D)
        path=dll_path if a else exe_path
        assert c>len(path)
        wr(b,(path+'\0').encode('utf-16le'))
        result=len(path)
    elif function=='GetProcessTimes':
        assert a==(1<<64)-1
        wr(b,q(launch_time))
    elif function=='GetModuleHandleExW':
        assert a==5 and b==D
        wr(c,q(D))
    elif function=='GetEnvironmentVariableW':
        assert readwide(a)=='APPDATA' and c>len(appdata)
        wr(b,(appdata+'\0').encode('utf-16le'));result=len(appdata)
    elif function=='CreateThread':
        assert D<c<D+len(dmem) and d==0
        worker[0]=c;result=0x9876
    elif function=='CloseHandle':
        if a!=0x9876:del handles[a]
    elif function=='GetLastError':result=last_err[0]
    elif function=='Sleep':
        assert a==500 and not handles
        resume[0]=unpack('<Q',rd(reg(SP),8))[0]
        u.emu_stop()
    elif function=='CreateFileW':
        path=readwide(a)
        mode=unpack('<I',rd(reg(SP)+40,4))[0]
        assert path in (live,prev,out,outprev),path
        if path in (live,prev):
            assert b==0x80000000 and c==7 and mode==3
            if path not in files or path in blocked:
                last_err[0]=32 if path in blocked else 2
                put(AX,(1<<64)-1)
                return
        else:
            assert b==0x40000000 and mode==4
            if path in blocked:
                last_err[0]=32
                put(AX,(1<<64)-1)
                return
            flags=unpack('<I',rd(reg(SP)+48,4))[0]
            assert flags&0x200000
            if path not in files:newfile(path,b'')
        result=0x500+len(handles)
        handles[result]=[path,0]
    elif function=='GetFileAttributesW':result=128 if readwide(a) in files else 0xffffffff
    elif function=='GetFileInformationByHandle':
        path=handles[a][0]
        ident,content,date,links=files[path]
        wr(b,pack('<13I',128,ident,0,0,0,date,0,1,0,len(content),links,0,ident))
    elif function=='SetFilePointerEx':
        assert c==0 and d==0
        handles[a][1]=b
    elif function=='SetEndOfFile':
        path,pos=handles[a]
        assert path in (out,outprev)
        truncations.append((path,pos))
        del files[path][1][pos:]
    elif function=='ReadFile':
        path,pos=handles[a]
        assert path in (live,prev)
        data=files[path][1][pos:pos+min(c,23031)]
        handles[a][1]+=len(data)
        wr(b,bytes(data));wr(d,i(len(data)))
    elif function=='WriteFile':
        path,pos=handles[a]
        assert path in (out,outprev)
        count=min(c,7203)
        files[path][1][pos:pos+count]=rd(b,count)
        handles[a][1]+=count;written[0]+=count
        wr(d,i(count))
    elif function=='GetModuleHandleW':
        if a: assert readwide(a)=='C:\\Games\\Dirt Town\\version.dll'
        result=(0 if fault=='noloader' else L) if a else G
    elif function=='GetProcAddress':
        assert a==L and readstr(b)=='ModLoaderApi'
        result=api_fn
    elif function=='GetCurrentProcess':result=(1<<64)-1
    elif function=='VirtualQuery':
        assert G<=a<G+gpe.OPTIONAL_HEADER.SizeOfImage and c==48
        prot=1 if fault=='unreadable' and a!=G else 0x20
        wr(b,pack('<QQIIQIIII',G,G,0x20,0,gpe.OPTIONAL_HEADER.SizeOfImage,0x1000,prot,0x1000000,0))
        result=48
    elif function=='VirtualProtect':
        assert a-G in pages and b==4096
        if c==0x40:
            assert a not in opened
            if fault==a-G:result=0
            else:
                opened.add(a)
                u.mem_protect(a,b,UC_PROT_ALL)
                wr(d,i(0x20))
        else:
            assert c==0x20 and a in opened
            opened.remove(a)
            u.mem_protect(a,b,UC_PROT_READ|UC_PROT_EXEC)
            wr(d,i(0x40))
    elif function=='FlushInstructionCache':
        assert a==(1<<64)-1 and b in opened and c==4096
        result=int(fault!='flush')
    elif function=='Setting':
        assert readstr(a)=='DirtTown8Player'
        value={'Test guest slot':setting, 'Reduce guest detail':reduce_detail}[readstr(b)]
        wr(c,(value.encode()+b'\0')[:d]);result=len(value)
    elif function=='HookCall':
        # Only the low 32 bits of each RVA are defined by the x64 ABI.
        b&=0xffffffff; c&=0xffffffff
        assert readstr(a)=='DirtTown8Player' and b==draw and c==world
        assert D<d<D+len(dmem) and not hook[0]
        assert G+b+5+unpack('<i',rd(G+b+1,4))[0]==G+c and rd(G+b,1)==b'\xe8'
        if fault=='hook':result=0
        else:
            hook[0]=d
            slot=unpack('<Q',rd(reg(SP)+40,8))[0]
            wr(slot,q(next(k for k,v in stubs.items() if v=='Draw')))
    elif function=='Draw':
        assert (a,b,c,d)==(view,0x11223344,site,0x55667788)
        assert reg(SP)%16==8
        assert rd(reg(SP)+40,4)==pack('<f',23.75)
        assert rd(reg(SP)+48,8)==q(0x123456789)
        observed.append(bytes(rd(view,0x10000)))
        if fault=='chain':wr(view+fields[0]+12,pack('<f',5.5))
    elif function=='Log':
        assert readstr(a)=='DirtTown8Player'
        msg=readstr(b)
        if '%s' in msg:
            args=(readstr(c),d) if '%lu' in msg else (readstr(c),)
            logs.append(msg%args)
        else:
            logs.append(msg%c if '%' in msg else msg)
    else:raise AssertionError(function)
    put(AX,result)
u.hook_add(UC_HOOK_CODE,stub,begin=A,end=A+0x200)
def attach(load=True):
    put(SP,S-8);wr(S-8,q(RETURN));put(CX,D);put(DX,int(load));put(R8,0)
    u.emu_start(D+dll.OPTIONAL_HEADER.AddressOfEntryPoint,RETURN,timeout=30000000)
    assert reg(IP)==RETURN and reg(AX)==1 and not opened
def reset():
    resume[0]=None
    hook[0]=None
    worker[0]=None
    wr(D,dmem)
    wr(API,i(5));wr(API+0x10,q(G));wr(API+0x98,q(A+0x400))
    wr(A+0x400,game_id.encode()+b'\0')
    for addr,key in stubs.items():
        if key=='Log':wr(API+0x18,q(addr))
        elif key=='Setting':wr(API+0x40,q(addr))
        elif key=='HookCall':wr(API+0x90,q(addr))
        elif key!='Draw':wr(D+imports[key],q(addr))
    logs.clear()
def run(start,stops):
    def stop(uc,addr,size,ctx):uc.emu_stop()
    hooks=[u.hook_add(UC_HOOK_CODE,stop,begin=G+s,end=G+s) for s in stops]
    try:
        u.emu_start(G+start,G+gpe.OPTIONAL_HEADER.SizeOfImage-1,count=4000)
        end=reg(IP)-G
        assert end in stops,(hex(start),hex(end))
        return end
    finally:
        for h in hooks:u.hook_del(h)
if modern:
    def host(mask,order=0,returning=0,steam=False):
        # Include the new connection itself, which the stock loop skips.
        guest=X+0x4000
        busy=[j+1 for j in range(7) if mask&(1<<j)]
        listed=[]
        for j in (reversed(busy) if order else busy):
            entry=X+0x5000+0x200*j
            wr(entry+8,i(j));listed.append(entry)
        if order!=2:listed.insert(0 if order else len(listed),guest)
        wr(guest+8,i(0xffffffff))
        entries=X+0x9000
        wr(entries,b''.join(map(q,listed)))
        wr(X+0x1460,q(entries)+q(entries+8*len(listed)))
        # Normal hosts enter with a successful parse. A Steam join can also
        # match an existing ID. The native handler then replaces the old link.
        put(SP,S);put(R14,guest);put(SI,1);wr(S+0xb30,q(X))
        if steam or returning:
            assert returning in busy or not returning
            for j in busy:wr(site+0x158b0+8*j,q(0x1000+j))
            put(R13,site);put(DI,0x1000+returning)
            start=0xbc980a
        else:
            start=0xbc558d
        end=run(start,[0xbca9cc,0xbc569a])
        if end==0xbca9cc:
            assert not returning and rd(guest+8,4)==i(0xffffffff)
            run(0xbca9cc,[0xbca9d1])
            reported=reg(DX)
            run(0xbca9ed,[0xbca9fd])
            assert reg(DX)==reported==rd(G+0xbc5681,1)[0]+1
            return None
        # Skip unrelated game data handling, resume at the native decision
        # between moving an existing link and storing a newly allocated ID.
        end=run(0xbc9716,[0xbc971f,0xbc9962])
        if returning:
            assert end==0xbc971f and reg(R15)==X+0x5000+0x200*returning
            assert rd(guest+8,4)==i(0xffffffff)
            run(end,[0xbc9723])
            assert reg(DX)==returning
            return returning
        assert end==0xbc9962
        assigned=unpack('<I',rd(guest+8,4))[0]
        assert assigned==reg(R8)
        return assigned
    def welcome(n,reconnect):
        put(SP,S);put(BX,X);wr(X+0x12f5,bytes([int(reconnect)]));wr(S+0x1b0,i(n))
        return run(0xba1aa4,[0xba1d44,0xba1ac6,0xba1de0])
    def check_logic(first,limit):
        for mask in range(128):
            expected=next((n for n in range(first,limit+1) if not mask&(1<<(n-1))),None)
            for order in (0,1,2):
                actual=host(mask,order)
                assert actual==expected,(mask,order,expected,actual)
        filled=(1<<limit)-1
        for order in (0,1,2):
            assert host(filled,order,steam=True) is None
            for returning in range(1,limit+1):
                assert host(filled,order,returning=returning)==returning
                assert host(1<<(returning-1),order,returning=returning)==returning
        for n in (0,1,2,3,4,5,6,7,8,9,0x7fffffff,0x80000000,0xffffffff):
            for reconnect in (False,True):
                expected=(0xba1de0 if reconnect else 0xba1ac6) if 1<=n<=limit else 0xba1d44
                assert welcome(n,reconnect)==expected
            put(R12,n)
            assert run(0xbc4ce5,[0xbc4d00,0xbc4ceb])==(0xbc4d00 if n<=limit else 0xbc4ceb)
            put(DX,n)
            assert run(0xbc49cc,[0xbc8b43,0xbc49d5])==(0xbc49d5 if n<=7 else 0xbc8b43)
else:
    def host(mask,order=0):
        # Include the new connection itself, which the stock loop skips.
        guest=X+0x4000
        busy=[j+1 for j in range(7) if mask&(1<<j)]
        listed=[]
        for j in (reversed(busy) if order else busy):
            entry=X+0x5000+0x200*j
            wr(entry+8,i(j));listed.append(entry)
        if order!=2:listed.insert(0 if order else len(listed),guest)
        wr(guest+8,i(0xffffffff))
        entries=X+0x9000
        wr(entries,b''.join(map(q,listed)))
        wr(X+0x1440,q(entries)+q(entries+8*len(listed)))
        put(SP,S);put(R14,guest);wr(S+0xb30,q(X))
        end=run(0xb51010,[0xb5684c,0xb51112])
        return None if end==0xb5684c else unpack('<I',rd(guest+8,4))[0]
    def welcome(n,reconnect):
        put(SP,S);put(BX,X);wr(X+0x12d5,bytes([int(reconnect)]));wr(S+0x190,i(n))
        return run(0xb2ee84,[0xb2f218,0xb2eea4,0xb2f350])
    def check_logic(first,limit):
        for mask in range(128):
            expected=next((n for n in range(first,limit+1) if not mask&(1<<(n-1))),None)
            for order in (0,1,2):
                actual=host(mask,order)
                assert actual==expected,(mask,order,expected,actual)
        for n in (0,1,2,3,4,5,6,7,8,9,0x7fffffff,0x80000000,0xffffffff):
            for reconnect in (False,True):
                expected=(0xb2f350 if reconnect else 0xb2eea4) if 1<=n<=limit else 0xb2f218
                assert welcome(n,reconnect)==expected
            put(R12,n)
            assert run(0xb51a87,[0xb51aa2,0xb51a8d])==(0xb51aa2 if n<=limit else 0xb51a8d)
            put(DX,n)
            assert run(0xb52619,[0xb54fbf,0xb52622])==(0xb52622 if n<=7 else 0xb54fbf)
def unchanged():
    assert rd(G,len(gmem))==gmem
fault=None
check_logic(1,3)
print('Stock host, guest, reconnect, roster warning, link bounds confirmed.')
for setting,first in [('0',1),('5',4),('8',7),('bogus',1),('',1)]:
    reset();attach()
    print(repr(setting),*logs)
    assert hook[0],logs
    if first==1: assert any(f'v{RELEASE} active. 8 players (1 host + 7 guests). Game {game_id}.' in line for line in logs)
    expected=bytearray(gmem)
    for off,v in edits.items():expected[off]=v
    expected[first_id]=first
    assert rd(G,len(gmem))==expected,logs
    check_logic(first,7)
    attach(False);unchanged()
    assert host(7) is None
print('All guest occupancy masks in three list orders passed. New guest rejection, reconnect checks, normal and test modes passed. Unload restored original bytes.')
setting='0'
for fault in [*pages,'oldgame','flush','unreadable','noloader','build','oldapi']:
    reset()
    if fault=='oldgame':wr(A+0x400,b'0a1b2c3d4e5f\0')
    if fault=='build':wr(A+0x400,b'other\0')
    if fault=='oldapi':wr(API,i(3))
    attach()
    unchanged()
    assert not worker[0] and not hook[0]
    assert fault=='noloader' or 'Inactive' in logs[-1],logs
fault=None
if modern:
    bad_sites=[0x84,0x1d0a6b9,0xbc559a,0xbc642e,0xbc567e,0xbc9855,0xbc9716,0xbc9940,0xbc9958,0xba1aa4,0xba1abb,0xba1ac2,0xba1ad7,0xba1de0,0xbc4ce5,0xbca9cc,0xbca9ed,0xba1d44,0xf685d2,0xbc4c6f,0xbc6459,0xbc49cc,*edits.keys()]
else:
    bad_sites=[0x84,0x1c88e39,0xb51028,0xb52a9c,0xb51108,0xb2ee84,0xb2ee99,0xb2eea0,0xb2eeb5,0xb2f350,0xb51a87,0xb5684c,0xb56865,0xb2f218,0xefeffa,0xb51a53,0xb51de0,0xb52619,*edits.keys()]
for off in bad_sites:
    reset();wr(G+off,bytes([gmem[off]^1]));attach()
    assert not worker[0] and not hook[0] and 'Inactive' in logs[-1],(hex(off),logs)
    assert rd(G+off,1)[0]==gmem[off]^1
    wr(G+off,gmem[off:off+1]);unchanged()
print('Unsupported builds, byte conflicts, missing loader, access and cache failure tests passed.')
def poll():
    if resume[0] is None:
        put(SP,S-8);wr(S-8,q(RETURN));put(CX,0)
        pc=worker[0]
    else:
        pc=resume[0]
        put(SP,reg(SP)+8)
    u.emu_start(pc,RETURN,count=100000)
    assert stubs.get(reg(IP))=='Sleep' and not handles
reset();attach()
assert worker[0]
newfile(out,b'left over from last launch\n')
newfile(outprev,b'older session\n')
poll()
assert files[out][1]==b'' and files[outprev][1]==b'older session\n'
assert truncations==[(out,0)]
newfile(live,b'old session\n')
files[live][2]=launch_time-10
newfile(prev,b'older session\n')
files[prev][2]=launch_time-20
written[0]=0
poll();poll()
assert files[out][1]==b'' and files[outprev][1]==files[prev][1]
assert written[0]==len(files[prev][1]) and truncations==[(out,0)]
files[prev]=files.pop(live)
newfile(live,b'net: listening for other players\r\n')
poll()
assert files[outprev][1]==b'old session\n' and files[out][1]==files[live][1]
assert truncations.count((out,0))==1
written[0]=0
poll()
assert written[0]==0
delta=b'net: waiting\r\n'*7000
files[live][1].extend(delta)
poll()
assert files[out][1]==files[live][1] and written[0]==len(delta)
files[live][1][:]=b'short\n'
files[live][2]+=1
poll()
assert files[out][1]==b'short\n'
files[live][1][:]=b'other\n'
files[live][2]+=1
poll()
assert files[out][1]==b'other\n'
blocked.add(live)
files[live][1].extend(b'network\n')
poll()
assert files[out][1]==b'other\n'
blocked.clear();poll()
assert files[out][1]==files[live][1]
del files[out]
poll()
assert files[out][1]==files[live][1]
files[out][3]=2
files[live][1].extend(b'join\n')
poll()
assert files[out][1]!=files[live][1]
files[out][3]=1
poll()
assert files[out][1]==files[live][1]
print('Log copy tests passed: prior session, rotation, partial I/O, growth, unchanged, truncation, rewrite, sharing violation, file recreation and hard link protection.')

def relaunch():
    global launch_time
    attach(False);unchanged()
    launch_time+=1000
    reset();attach()
    truncations.clear()
relaunch()
old=bytes(files[live][1])
blocked.add(live)
poll()
assert files[out][1]==b'' and files[live][1]==old
blocked.clear()
poll()
assert files[out][1]==b'' and truncations==[(out,0)]
files[prev]=files.pop(live)
newfile(live,b'fresh\n')
poll()
assert files[out][1]==b'fresh\n' and files[outprev][1]==old
# The game's log may already have current launch lines when the DLL starts.
relaunch()
newfile(live,b'new launch already started\n')
blocked.add(out)
poll()
assert files[out][1]==b'fresh\n' and not truncations
blocked.clear()
poll();poll()
assert files[out][1]==files[live][1] and truncations==[(out,0)]
relaunch()
del files[out]
del files[live]
poll()
assert files[out][1]==b'' and truncations==[(out,0)]
relaunch()
files[out][1].extend(b'protected target')
files[out][3]=2
poll()
assert files[out][1]==b'protected target' and not truncations
files[out][3]=1
poll()
assert files[out][1]==b'' and truncations==[(out,0)]
print('Per-launch clearing passed for stale, missing, locked and already-active source logs. Previous log retained. Output lock retried.')

attach(False);unchanged()
# Exercise the compiled x64 guest callback. The site is read-only. Use the
# exact game build's constructor tables as the sample renderer state.
from unicorn import UC_HOOK_MEM_WRITE

# Cross-check the span calculation using the game's own occupancy counter.
# The span's contents are deliberately unmapped. Only the count is needed.
if modern:
    for population in range(1,9):
        wr(site+roster,q(0x34000000)+q(0x34000000+40*population))
        put(DI,site)
        assert run(0xcfef44,[0xcfef7d])==0xcfef7d
        assert reg(AX)==population
    fields=(0x61c,0x62c,0x63c,0x788,0x93c,0x94c)
    base_view=bytearray(b'\xa5'*0x10000)
    # The constructor stores the middle two far distances and the last
    # far distance via immediate operands. Read all four from this build.
    for field,source in zip(fields,(0x1cd4eac,None,0x1cd4ec0,0x1cd4fe0,0x1cd5180,0x1cd5190)):
        if source is not None:base_view[field:field+16]=gmem[source:source+16]
    base_view[0x62c:0x63c]=gmem[0x1cd4ebc:0x1cd4ec0]+gmem[0x8fddaa:0x8fddb2]+gmem[0x8fe025:0x8fe029]
    assert unpack('<4f',base_view[0x62c:0x63c])==(80,120,160,240)
    assert unpack('<4f',base_view[0x94c:0x95c])==(1,1,.5,1)
    assert unpack('<4f',base_view[0x61c:0x62c])==(4,6,8,12)
    assert unpack('<4I',base_view[0x63c:0x64c])==(2,2,2,1)
    assert unpack('<4f',base_view[0x788:0x798])==(1,1,2,4)
    assert unpack('<4f',base_view[0x93c:0x94c])==(.5,1,2,2)
else:
    for population in range(1,9):
        wr(site+0x16278,q(0x34000000)+q(0x34000000+40*population))
        put(DI,site)
        assert run(0xc98584,[0xc985bd])==0xc985bd
        assert reg(AX)==population
    fields=(0x614,0x624,0x634,0x780,0x934,0x944)
    base_view=bytearray(b'\xa5'*0x10000)
    for field,source in zip(fields,(0x1c53604,0x1c53614,0x1c53620,0x1c53740,0x1c538e0,0x1c538f0)):
        base_view[field:field+16]=gmem[source:source+16]
    # coarse_far_m's last value is initialized separately.
    base_view[0x630:0x634]=pack('<f',240.)
    assert unpack('<4f',base_view[0x614:0x624])==(4,6,8,12)
    assert unpack('<4I',base_view[0x634:0x644])==(2,2,2,1)
    assert unpack('<4f',base_view[0x780:0x790])==(1,1,2,4)
    assert unpack('<4f',base_view[0x934:0x944])==(.5,1,2,2)
writes=[]
def watch(uc,access,addr,size,val,ctx):
    writes.append((addr-view,size))
u.hook_add(UC_HOOK_MEM_WRITE,watch,begin=view,end=view+0xffff)
def frame(pop,local=1,preset=3,mp=1,override=None,first=0x34000000,span=None):
    active=5<=pop<=8 and 1<=local<=7 and mp==1 and preset in (2,3)
    if span is not None or not first or first%8:active=False
    before=base_view.copy()
    before[preset_offset:preset_offset+4]=i(preset)
    for off,val in (override or {}).items():before[off:off+4]=val
    wr(view,bytes(before))
    wr(site+mp_offset,bytes([mp]))
    wr(site+local_offset,i(local))
    wr(site+roster,q(first)+q(first+(pop*40 if span is None else span)))
    want=before.copy()
    allowed=set()
    if active:
        for off in fields:
            typ='<I' if off==fields[2] else '<f'
            x=off+4*preset
            normal=unpack(typ,before[x:x+4])[0]
            medium=unpack(typ,before[off+4:off+8])[0]
            can_change=normal<medium<=2 if off==fields[2] else 0<medium<normal<float('inf')
            if can_change:
                want[x:x+4]=before[off+4:off+8]
                allowed.add((x,4))
    writes.clear();observed.clear()
    put(SP,S-8);wr(S-8,q(RETURN));put(CX,view);put(DX,0x11223344);put(R8,site);put(R9,0x55667788)
    wr(S+32,pack('<f',23.75));wr(S+40,q(0x123456789))
    u.emu_start(hook[0],RETURN,count=4000)
    assert reg(IP)==RETURN and len(observed)==1
    assert observed[0]==want,(pop,local,preset,mp,writes,allowed)
    assert set(writes)==allowed
    if fault=='chain':before[fields[0]+12:fields[0]+16]=pack('<f',5.5)
    assert rd(view,len(before))==before
reset();attach();assert hook[0]
logs.clear()
for population in (4,5,5,6,7,8,5,4,4):frame(population)
assert len(logs)==2 and 'active (5 players)' in logs[0] and 'inactive' in logs[1],logs
for pop in range(1,9):
    for player in range(8):
        for preset in range(4):
            frame(pop,player,preset)
            frame(pop,player,preset,mp=0)
for p in (0,8,0xffffffff):frame(6,local=p)
for p in (4,0xffffffff):frame(6,preset=p)
for delta in (-40,1,159,199,201,319,321,360):frame(5,span=delta)
for start in (0,1,0x10003):frame(5,first=start)
frame(6,mp=2)
frame(6,override={fields[0]+4:i(0),fields[1]+4:i(0x7fc00000),fields[2]+4:i(3),fields[3]+12:pack('<f',.5),fields[4]+12:i(0x7f800000),fields[5]+4:pack('<f',-1)})
fault='chain';frame(6);fault=None
attach(False);unchanged()
if modern:
    render_sites=[0x8e75d6,0x8e7842,0x8e7855,0x8e7866,0xc5b460,0xbce8f2,0xbce906,0xcfef44,0xcfef73,0xc3760f,0xc3762d,0xc37643,0xc37823,0xc5c0e4,0xc3e721,0xc3f070]
else:
    render_sites=[0x87f776,0xc98584,0xb57d4a,0xbc3ced,0xbe87a4,0xbcade1]
for reason in ('hook','missing','disabled','absent setting',*render_sites):
    reset();fault=reason
    reduce_detail='0' if reason=='disabled' else '' if reason=='absent setting' else '1'
    if isinstance(reason,int):wr(G+reason,bytes([gmem[reason]^1]))
    if reason=='missing':wr(API+0x90,q(0))
    attach()
    assert bool(hook[0])==(reason=='absent setting'),(hex(reason) if isinstance(reason,int) else reason,logs)
    assert all(rd(G+off,1)[0]==val for off,val in edits.items())
    assert host(0b0111111)==7 and welcome(7,False)==(0xba1ac6 if modern else 0xb2eea4)
    attach(False)
    if isinstance(reason,int):wr(G+reason,gmem[reason:reason+1])
    unchanged()
print('Guest detail passed: 512 role/roster/preset combinations, 4-5-4 transitions, sparse IDs, bad inputs, disabled/missing hook, render-only conflicts, downstream calls and restoration.')
# Confirm ambiguous messages fail before any patch or draw registration.
fault=None
reduce_detail='1'
label=b'net: a joiner is turned away, the session holds %d players\0'
data_section=next(h for h in gpe.sections if h.Name.rstrip(b'\0')==b'.rdata')
duplicate=data_section.VirtualAddress+128
reset()
wr(G+duplicate,label)
attach()
assert not worker[0] and not hook[0] and 'Inactive' in logs[-1],logs
wr(G+duplicate,gmem[duplicate:duplicate+len(label)])
unchanged()

# Synthetic rebuild in emulator memory only. Move *all* of the code and
# data by one page, fix the function bounds, and change the timestamp
# and game ID. No file is modified. Only the relocated edits should occur.
reset()
delta=0x1000
header=gpe.OPTIONAL_HEADER
size=header.SizeOfImage
u.mem_map(G+size,delta,UC_PROT_READ|UC_PROT_EXEC)
moved=bytearray(gmem[:delta]+bytes(delta)+gmem[delta:])
def change(obj,key,value):
    off=obj.get_field_absolute_offset(key)
    moved[off:off+4]=i(value)
change(gpe.FILE_HEADER,'TimeDateStamp',0x70605040)
change(header,'SizeOfImage',size+delta)
change(header,'AddressOfEntryPoint',header.AddressOfEntryPoint+delta)
change(header,'BaseOfCode',header.BaseOfCode+delta)
for section in gpe.sections:
    change(section,'VirtualAddress',section.VirtualAddress+delta)
for d in header.DATA_DIRECTORY:
    if d.VirtualAddress:change(d,'VirtualAddress',d.VirtualAddress+delta)
table=header.DATA_DIRECTORY[3]
for off in range(table.VirtualAddress+delta,table.VirtualAddress+delta+table.Size,4):
    moved[off:off+4]=i(unpack('<I',moved[off:off+4])[0]+delta)
next_id=b'a1b2c3d4e5f6'
moved=moved.replace(game_id.encode(),next_id)
wr(G,bytes(moved))
wr(A+0x400,next_id+b'\0')
pages={off+delta for off in pages}
draw+=delta
world+=delta
attach()
assert hook[0] and any('8 players' in line for line in logs),logs
expected=moved.copy()
for off,value in edits.items():expected[off+delta]=value
assert rd(G,len(expected))==expected
attach(False)
assert rd(G,len(moved))==moved
print('Duplicate message rejected. Relocated code, data, changed game ID and timestamp passed, including unload.')
print('Offline x64 emulation verified. Live multiplayer still requires in-game testing.')
