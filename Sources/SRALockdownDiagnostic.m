// Temporary observation only. No pairing data, payloads or address strings.
#include <os/log.h>
#include <dispatch/dispatch.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

extern void MSHookFunction(void *, void *, void **);
static int (*SRAOriginalGetSocketOption)(int, int, int, void *, socklen_t *);
static os_log_t SRADiagnosticLog;
static uint64_t SRADiagnosticStart;
static unsigned SRADiagnosticReports;
static __thread bool SRAReporting;

static uint64_t SRADiagnosticSeconds(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (uint64_t)value.tv_sec;
}

static int SRADiagnosticGetSocketOption(int fd, int level, int option,
                                       void *value, socklen_t *length) {
    // The original runs exactly once, with exactly the caller's arguments.
    int result = SRAOriginalGetSocketOption(fd, level, option, value, length);
    int savedError = errno;
    uint64_t now = 0;
    if (level == IPPROTO_TCP && option == 0x204 && !SRAReporting &&
        (now = SRADiagnosticSeconds()) >= SRADiagnosticStart &&
        now - SRADiagnosticStart < 120 &&
        __atomic_load_n(&SRADiagnosticReports, __ATOMIC_RELAXED) < 64) {
        SRAReporting = true;
        unsigned sequence = __atomic_add_fetch(&SRADiagnosticReports, 1, __ATOMIC_RELAXED);
        if (sequence <= 64) {
            int pidValue = -1;
            bool pidValid = result == 0 && value && length && *length >= sizeof(pid_t);
            if (pidValid) {
                pid_t peerPID;
                memcpy(&peerPID, value, sizeof(peerPID));
                pidValue = (int)peerPID;
            }
            struct sockaddr_storage peer = {0};
            socklen_t size = sizeof(peer);
            int peerResult = getpeername(fd, (struct sockaddr *)&peer, &size);
            int family = peerResult == 0 ? peer.ss_family : -1;
            bool loopback = false;
            if (family == AF_INET && size >= sizeof(struct sockaddr_in)) {
                const struct sockaddr_in *address = (const void *)&peer;
                loopback = address->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
            } else if (family == AF_INET6 && size >= sizeof(struct sockaddr_in6)) {
                const struct sockaddr_in6 *address = (const void *)&peer;
                loopback = IN6_IS_ADDR_LOOPBACK(&address->sin6_addr);
            }
            os_log(SRADiagnosticLog,
                   "SRA lockdiag seq=%u fd=%d result=%d failureErrno=%d pidValid=%d peerPID=%d peerFamily=%d exactLoopback=%d build=%{public}s",
                   sequence, fd, result, result < 0 ? savedError : 0,
                   pidValid, pidValue, family, loopback, APELIN_BUILD_ID);
        }
        SRAReporting = false;
    }
    errno = savedError;
    return result;
}

__attribute__((constructor)) static void SRAInstallLockdownDiagnostic(void) {
    const char *process = getprogname();
    if (!process || strcmp(process, "lockdownd") != 0) return;
    SRADiagnosticLog = os_log_create("com.xx.autosidestore", "lockdown-observer");
    SRADiagnosticStart = SRADiagnosticSeconds();
    if (!SRADiagnosticStart) return;
    void *symbol = dlsym(RTLD_DEFAULT, "getsockopt");
    if (!symbol) {
        os_log_error(SRADiagnosticLog, "SRA lockdiag symbol unavailable build=%{public}s", APELIN_BUILD_ID);
        return;
    }
    MSHookFunction(symbol, (void *)SRADiagnosticGetSocketOption,
                   (void **)&SRAOriginalGetSocketOption);
    os_log(SRADiagnosticLog, "ApelinLoaded %{public}s lockdiag ready=%d windowSeconds=120 maxReports=64",
           APELIN_BUILD_ID, SRAOriginalGetSocketOption != NULL);
}
