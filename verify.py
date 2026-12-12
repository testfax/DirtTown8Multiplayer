"""Run DirtTown8Player's compiled entry point and the game ID checks offline.
Needs Python 3.10+, pefile, unicorn 2.1.x, the Windows game and Mod Loader 2.4.0.
Run with python verify.py PATH_TO_DIRTTOWN_EXE PATH_TO_VERSION_DLL
Only reads local files. Windows services, logging and the settings value are simulated.
"""
from pathlib import Path
from hashlib import sha256
from struct import pack, unpack
import sys
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_ALL
from unicorn.x86_const import (UC_X86_REG_RAX as AX, UC_X86_REG_RBX as BX, UC_X86_REG_RCX as CX,
    UC_X86_REG_RDX as DX, UC_X86_REG_R8 as R8, UC_X86_REG_R9 as R9, UC_X86_REG_R12 as R12,
    UC_X86_REG_R14 as R14, UC_X86_REG_RSP as SP, UC_X86_REG_RIP as IP)
root=Path(__file__).resolve().parent
module=root/'mods/DirtTown8Player/DirtTown8Player.dll'
game,loader=map(Path,sys.argv[1:3])
assert sha256(game.read_bytes()).hexdigest()=='669f09a3627b38e7ca06119b6f39a6220142ea0dd7d417cf2765d531291c73e1'
assert sha256(loader.read_bytes()).hexdigest()=='4a2563fe027e668fec244db45d37be26f2847be96d38b2cd0392b3ca8ff88898'
gpe=pefile.PE(str(game),fast_load=True)
lpe=pefile.PE(str(loader))
dll=pefile.PE(str(module))
G=0x145000000
L=lpe.OPTIONAL_HEADER.ImageBase
D=0x1a1000000
A=0x22000000
S=A+0x30000
RETURN=A+0x900
X=A+0x40000
API=L+0x16e660
api_fn=L+next(s.address for s in lpe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'ModLoaderApi')
imports={x.name.decode():x.address-dll.OPTIONAL_HEADER.ImageBase for i in dll.DIRECTORY_ENTRY_IMPORT for x in i.imports}
assert set(imports)=={'FlushInstructionCache','GetModuleFileNameW','VirtualProtect','GetCurrentProcess','GetModuleHandleW','GetProcAddress',
    'GetProcessTimes','GetModuleHandleExW','CreateThread','CloseHandle','GetEnvironmentVariableW','CreateFileW',
    'GetFileAttributesW','GetFileInformationByHandle','GetLastError','SetFilePointerEx',
    'ReadFile','WriteFile','SetEndOfFile','Sleep'}
dll.relocate_image(D)
dmem=dll.get_memory_mapped_image()
gmem=gpe.get_memory_mapped_image(max_virtual_address=0x4000000)
lmem=lpe.get_memory_mapped_image()
pages={0xb2e000,0xb2f000,0xb51000,0xb56000}
edits={0xb5684d:8,0xb5686e:8,0xb2f21a:8,0xb51a8f:8,0xb51a8a:7,0xb2ee90:6,0xb5110b:7}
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
stubs={A+0x10*j:key for j,key in enumerate([*imports,'Log','Setting'])}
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
        assert readstr(a)=='DirtTown8Player' and readstr(b)=='Test guest slot'
        wr(c,(setting.encode()+b'\0')[:d]);result=len(setting)
    elif function=='Log':
        assert readstr(a)=='DirtTown8Player'
        msg=readstr(b)
        logs.append(msg%(readstr(c),d) if '%s' in msg else msg%c if '%' in msg else msg)
    else:raise AssertionError(function)
    put(AX,result)
u.hook_add(UC_HOOK_CODE,stub,begin=A,end=A+0x200)
def attach(load=True):
    put(SP,S-8);wr(S-8,q(RETURN));put(CX,D);put(DX,int(load));put(R8,0)
    u.emu_start(D+dll.OPTIONAL_HEADER.AddressOfEntryPoint,RETURN,count=40000)
    assert reg(IP)==RETURN and reg(AX)==1 and not opened
def reset():
    resume[0]=None
    wr(D,dmem)
    wr(API,i(5));wr(API+0x10,q(G));wr(API+0x98,q(A+0x400))
    wr(A+0x400,b'5c25db8fe242\x00')
    for addr,key in stubs.items():
        if key=='Log':wr(API+0x18,q(addr))
        elif key=='Setting':wr(API+0x40,q(addr))
        else:wr(D+imports[key],q(addr))
    logs.clear()
def run(start,stops):
    def stop(uc,addr,size,ctx):uc.emu_stop()
    hooks=[u.hook_add(UC_HOOK_CODE,stop,begin=G+s,end=G+s) for s in stops]
    try:
        u.emu_start(G+start,G+0x1bab000,count=4000)
        end=reg(IP)-G
        assert end in stops,(hex(start),hex(end))
        return end
    finally:
        for h in hooks:u.hook_del(h)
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
    expected=bytearray(gmem)
    for off,v in edits.items():expected[off]=v
    expected[0xb5102a]=first
    assert rd(G,len(gmem))==expected,logs
    check_logic(first,7)
    attach(False);unchanged()
    assert host(7) is None
print('All guest occupancy masks in three list orders passed. Normal and test modes passed. Unload restored original bytes.')
setting='0'
for fault in [*pages,'flush','noloader','build','oldapi']:
    reset()
    if fault=='build':wr(A+0x400,b'other\0')
    if fault=='oldapi':wr(API,i(3))
    attach()
    unchanged()
    assert fault=='noloader' or 'Inactive' in logs[-1],logs
fault=None
bad_sites=[0x88,0x1c88e39,0xb51028,0xb52a9c,0xb51108,0xb2ee84,0xb51a87,0xb5684c,0xb56865,0xb2f218,0xefeffa,0xb51a53,0xb51de0,0xb52619,*edits.keys()]
for off in bad_sites:
    reset();wr(G+off,bytes([gmem[off]^1]));attach()
    assert 'Inactive' in logs[-1],logs
    assert rd(G+off,1)[0]==gmem[off]^1
    wr(G+off,gmem[off:off+1]);unchanged()
print('Unsupported builds, byte conflicts, missing loader, access and cache failure tests passed.')
print('Offline x64 emulation verified. Live multiplayer still requires in-game testing.')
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
