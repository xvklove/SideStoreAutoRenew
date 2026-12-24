// Read-only ownership inspection. Build with Foundation and the existing Darwin ABI header.
#import <Foundation/Foundation.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "probe-proc-info.h"
extern int proc_pidpath(int, void *, uint32_t);

static int inspect(pid_t pid) {
    char path[4096] = {0};
    errno = 0;
    int pathBytes = proc_pidpath(pid, path, sizeof(path));
    int pathError = pathBytes > 0 ? 0 : errno;
    const char *base = strrchr(path, '/'); base = base ? base + 1 : path;
    BOOL allowed = pathBytes > 0 && (!strcmp(base, "TunnelProv") ||
        !strcmp(base, "nesessionmanager") || !strcmp(base, "neagent") || !strcmp(base, "nehelper"));
    NSMutableDictionary *out = [@{@"pid":@(pid), @"readOnly":@YES,
        @"pathErrno":@(pathError), @"allowedProcess":@(allowed)} mutableCopy];
    NSMutableArray *matches = [NSMutableArray array];
    NSString *stage = @"process-check";
    int error = 0, queried = 0, failures = 0;
    if (allowed) {
        out[@"process"] = [NSString stringWithUTF8String:base];
        stage = @"list-fds";
        // Fixed bounded buffer avoids assuming the fd count remains stable between two calls.
        const int capacity = 65536;
        struct proc_fdinfo *fds = calloc(1, capacity);
        if (!fds) error = ENOMEM;
        else {
            errno = 0;
            int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
            if (bytes <= 0) error = errno ? errno : EIO;
            else if (bytes >= capacity || bytes % sizeof(*fds)) error = EOVERFLOW;
            else {
                for (size_t i = 0; i < (size_t)bytes / sizeof(*fds); ++i) {
                    if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
                    struct socket_fdinfo info = {0};
                    errno = 0;
                    int got = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
                    ++queried;
                    if (got != sizeof(info)) { ++failures; continue; }
                    // XNU proc_info.h: SOCKINFO_KERN_CTL=6; kern_ctl_info starts with
                    // six uint32_t fields then kcsi_name. Copy only known metadata.
                    if (info.psi.soi_kind != 6 || info.psi.soi_family != AF_SYSTEM) continue;
                    uint32_t fields[6] = {0};
                    memcpy(fields, &info.psi.soi_proto, sizeof(fields));
                    const char expected[] = "com.apple.net.utun_control";
                    char name[sizeof(expected)] = {0};
                    memcpy(name, (const char *)&info.psi.soi_proto + sizeof(fields), sizeof(name));
                    if (memcmp(name, expected, sizeof(expected))) continue;
                    [matches addObject:@{@"fd":@(fds[i].proc_fd), @"control":@"com.apple.net.utun_control",
                        @"controlID":@(fields[0]), @"registeredUnit":@(fields[1]), @"unit":@(fields[5])}];
                }
                stage = @"complete";
            }
            free(fds);
        }
    } else error = pathError ? pathError : EPERM;
    out[@"stage"] = stage; out[@"errno"] = @(error);
    out[@"queriedSockets"] = @(queried); out[@"failedSocketReads"] = @(failures);
    out[@"utunControls"] = matches;
    out[@"limitation"] = @"Snapshot only; no automatic unit-to-ifname claim; shared descriptors may appear in multiple processes.";
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
    return error || failures ? 1 : 0;
}
int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2 || argc > 5) return 2;
        pid_t pids[4];
        for (int i = 1; i < argc; ++i) {
            if (!argv[i][0] || strspn(argv[i], "0123456789") != strlen(argv[i])) return 2;
            errno = 0; char *end = NULL; long value = strtol(argv[i], &end, 10);
            if (errno || !end || *end || value <= 0 || value > INT_MAX) return 2;
            pids[i - 1] = (pid_t)value;
        }
        int failed = 0;
        for (int i = 1; i < argc; ++i) failed |= inspect(pids[i - 1]);
        return failed;
    }
}
