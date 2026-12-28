/* Negative control: temporary flags do not revoke outstanding file views.
 * Uses only synthetic bytes. Never accept a caller-supplied file path. */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s error=%lu\n", __LINE__, #x, GetLastError()); exit(2); \
} } while (0)

int main(void) {
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD n = 0;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &n));
    CHECK(!elevation.TokenIsElevated);
    CloseHandle(token);
    WCHAR path[128];
    swprintf(path, 128, L"build\\synthetic-temporary-%lu.tmp", GetCurrentProcessId());
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE writer = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, share, NULL,
        CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(writer != INVALID_HANDLE_VALUE);
    BYTE marker[4096], result[4096];
    memset(marker, 0x35, sizeof marker);
    CHECK(WriteFile(writer, marker, sizeof marker, &n, NULL) && n == sizeof marker);
    FILE_STANDARD_INFO info;
    CHECK(GetFileInformationByHandleEx(writer, FileStandardInfo, &info, sizeof info));
    printf("temporary file: logical=%lld allocated=%lld (not a physical write measurement)\n",
           info.EndOfFile.QuadPart, info.AllocationSize.QuadPart);
    HANDLE reader = CreateFileW(path, GENERIC_READ, share, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(reader != INVALID_HANDLE_VALUE);
    HANDLE mapping = CreateFileMappingW(reader, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(mapping);
    const BYTE *view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof marker);
    CHECK(view);
    CHECK(CloseHandle(mapping));
    OVERLAPPED range = {0};
    CHECK(LockFileEx(writer, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                     0, sizeof marker, 0, &range));
    CHECK(!ReadFile(reader, result, sizeof result, &n, NULL) && GetLastError()==ERROR_LOCK_VIOLATION);
    HANDLE fresh = CreateFileW(path, GENERIC_READ, share, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fresh != INVALID_HANDLE_VALUE);
    CHECK(!ReadFile(fresh, result, sizeof result, &n, NULL) && GetLastError()==ERROR_LOCK_VIOLATION);
    CHECK(!memcmp(view, marker, sizeof marker));
    HANDLE second = CreateFileMappingW(fresh, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(second);
    const BYTE *late = MapViewOfFile(second, FILE_MAP_READ, 0, 0, sizeof marker);
    CHECK(late && !memcmp(late, marker, sizeof marker));
    CHECK(UnmapViewOfFile(late) && CloseHandle(second) && CloseHandle(fresh));
    CHECK(UnlockFileEx(writer, 0, sizeof marker, 0, &range));
    puts("COUNTEREXAMPLE LockFileEx: old and new ReadFile denied, old and new mapped views readable");
    LARGE_INTEGER zero = {0};
    CHECK(SetFilePointerEx(writer, zero, NULL, FILE_BEGIN));
    BOOL truncated = SetEndOfFile(writer);
    DWORD error = truncated ? ERROR_SUCCESS : GetLastError();
    printf("truncate with active view: success=%d error=%lu\n", truncated, error);
    CHECK(CloseHandle(writer));
    CHECK(!truncated && error == ERROR_USER_MAPPED_FILE);
    CHECK(ReadFile(reader, result, sizeof result, &n, NULL) && n == sizeof result);
    CHECK(!memcmp(marker, result, n));
    CHECK(CloseHandle(reader));
    CHECK(!memcmp(view, marker, sizeof marker));
    CHECK(UnmapViewOfFile(view));
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
    puts("COUNTEREXAMPLE delete-on-close: old handle and view retained readable bytes; cleanup verified");
    return 0;
}
