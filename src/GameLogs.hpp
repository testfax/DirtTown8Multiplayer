#pragma once
// The game opens its logs in the roaming profile. Mirror both names independently,
// including the previous run on the first launch after installing this version.
namespace { namespace GameLogs {
constexpr unsigned capacity = 1024;
constexpr DWORD shared = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
static wchar_t source[capacity], destination[capacity];
static BYTE buffer[32768];
static HMODULE module;
static const MLApi* ml;
static unsigned src, dst;

struct Mirror {
    const wchar_t* leaf;
    unsigned long long id, created, copied, written;
    DWORD lastError;
};
static Mirror current{L"dirttown.log",0,0,0,0,0};
static Mirror previous{L"dirttown.prev.log",0,0,0,0,0};
static bool cleared;
static unsigned long long launched;

bool join(wchar_t* path,unsigned n,const wchar_t* tail) {
    while (*tail && n+1 < capacity) path[n++]=*tail++;
    path[n]=0;
    return *tail==0;
}
unsigned long long pair(DWORD high,DWORD low) {
    return (static_cast<unsigned long long>(high)<<32) | low;
}
unsigned long long value(FILETIME t) { return pair(t.dwHighDateTime,t.dwLowDateTime); }
unsigned long long sizeOf(const BY_HANDLE_FILE_INFORMATION& f) { return pair(f.nFileSizeHigh,f.nFileSizeLow); }
unsigned long long identity(const BY_HANDLE_FILE_INFORMATION& f) { return pair(f.nFileIndexHigh,f.nFileIndexLow); }
struct Handle {
    HANDLE h;
    ~Handle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};
bool seek(HANDLE h,unsigned long long n) {
    LARGE_INTEGER p; p.QuadPart=static_cast<LONGLONG>(n);
    return SetFilePointerEx(h,p,nullptr,FILE_BEGIN)!=0;
}
bool regularCopy(const BY_HANDLE_FILE_INFORMATION& f) {
    return f.nNumberOfLinks==1 &&
           !(f.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY));
}
// Clear only the mod-side copy once per launch, before trying to read the source.
// An editor may lock the file. Remain in the reset step until it can be cleared.
DWORD resetCurrent() {
    Handle output{CreateFileW(destination,GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if (output.h==INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION out;
    if (!GetFileInformationByHandle(output.h,&out)) return GetLastError();
    if (!regularCopy(out)) return ERROR_ACCESS_DENIED;
    if (!seek(output.h,0) || !SetEndOfFile(output.h)) return GetLastError();
    cleared=true;
    return ERROR_SUCCESS;
}
DWORD mirror(Mirror& m) {
    if (!join(destination,dst,m.leaf)) return ERROR_FILENAME_EXCED_RANGE;
    if (&m==&current) {
        if (!cleared) {
            const DWORD err=resetCurrent();
            if (err) return err;
        }
        if (!launched) {
            FILETIME start,exit,kernel,user;
            if (!GetProcessTimes(GetCurrentProcess(),&start,&exit,&kernel,&user)) return GetLastError();
            launched=value(start);
        }
    }
    if (!src) return ERROR_PATH_NOT_FOUND;
    if (!join(source,src,m.leaf)) return ERROR_FILENAME_EXCED_RANGE;
    Handle input{CreateFileW(source,GENERIC_READ,shared,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr)};
    if (input.h==INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION f;
    if (!GetFileInformationByHandle(input.h,&f)) return GetLastError();
    // The DLL can load before Dirt Town rotates its own log. Ignore that stale
    // file, while retaining launch messages written before the DLL initialized.
    if (&m==&current && value(f.ftCreationTime)<launched && value(f.ftLastWriteTime)<launched)
        return ERROR_SUCCESS;
    const auto size=sizeOf(f);
    const bool sameFile=m.id==identity(f) && m.created==value(f.ftCreationTime);
    if (sameFile && size==m.copied && m.written==value(f.ftLastWriteTime) &&
        GetFileAttributesW(destination)!=INVALID_FILE_ATTRIBUTES) return ERROR_SUCCESS;

    Handle output{CreateFileW(destination,GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    if (output.h==INVALID_HANDLE_VALUE) return GetLastError();
    BY_HANDLE_FILE_INFORMATION out;
    if (!GetFileInformationByHandle(output.h,&out)) return GetLastError();
    // Only write regular, independent files in the mod directory.
    if (!regularCopy(out) || (f.dwVolumeSerialNumber==out.dwVolumeSerialNumber && identity(f)==identity(out)))
        return ERROR_ACCESS_DENIED;

    const bool append=sameFile && size>m.copied && sizeOf(out)==m.copied;
    auto offset=append ? m.copied : 0ULL;
    if (!seek(input.h,offset) || !seek(output.h,offset)) return GetLastError();
    while (offset<size) {
        const DWORD want=(size-offset>sizeof(buffer)) ? DWORD(sizeof(buffer)) : DWORD(size-offset);
        DWORD got=0;
        if (!ReadFile(input.h,buffer,want,&got,nullptr)) return GetLastError();
        if (!got) return ERROR_HANDLE_EOF;
        DWORD pos=0;
        while (pos<got) {
            DWORD sent=0;
            if (!WriteFile(output.h,buffer+pos,got-pos,&sent,nullptr)) return GetLastError();
            if (!sent) return ERROR_WRITE_FAULT;
            pos+=sent;
        }
        offset+=got;
    }
    if (sizeOf(out)>size && !SetEndOfFile(output.h)) return GetLastError();
    m.id=identity(f); m.created=value(f.ftCreationTime);
    m.copied=size; m.written=value(f.ftLastWriteTime);
    return ERROR_SUCCESS;
}
void update(Mirror& m) {
    const DWORD err=mirror(m);
    if (err!=m.lastError && err && err!=ERROR_FILE_NOT_FOUND && err!=ERROR_PATH_NOT_FOUND)
        ml->Log("DirtTown8Player","Cannot mirror %s (Windows error %lu). Will retry.",
                &m==&current ? "dirttown.log" : "dirttown.prev.log",err);
    m.lastError=err;
}
DWORD WINAPI run(void*) {
    constexpr wchar_t suffix[]=L"\\Dirt Town\\";
    const DWORD n=GetEnvironmentVariableW(L"APPDATA",source,capacity);
    dst=GetModuleFileNameW(module,destination,capacity);
    if (!dst || dst>=capacity) {
        ml->Log("DirtTown8Player","Cannot locate mod folder.");
        return 0;
    }
    while (destination[dst-1]!=L'\\' && destination[dst-1]!=L'/') {
        if (--dst==0) return 0;
    }
    if (n && n<capacity && join(source,n,suffix)) src=n+unsigned(sizeof(suffix)/sizeof(suffix[0]))-1;
    else ml->Log("DirtTown8Player","Cannot locate game logs. Clearing the local current log only.");
    for (;;) {
        update(current);
        update(previous);
        Sleep(500);
    }
}
void begin(HMODULE self,const MLApi* api) {
    // The worker runs independently of the render loop, including blocking joins.
    // Keep its code resident to support process-lifetime logging. No waits in DllMain.
    HMODULE owner=nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(self),&owner)) {
        api->Log("DirtTown8Player","Could not start local game log copies.");
        return;
    }
    ml=api; module=owner;
    const HANDLE t=CreateThread(nullptr,0,run,nullptr,0,nullptr);
    if (t) {
        CloseHandle(t);
        api->Log("DirtTown8Player","Game log copies enabled beside the DLL (dirttown.log, dirttown.prev.log).");
    } else api->Log("DirtTown8Player","Could not start log worker (Windows error %lu).",GetLastError());
}
} }
