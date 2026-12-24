// Reuse the signed diagnostic's Darwin ABI, bounded TCP tests and QueryType probe.
#define main SRAExistingProbeMain
#include "lockdown-probe.m"
#undef main
#include <net/if_dl.h>
#include <sys/wait.h>
#include <signal.h>
#include <dlfcn.h>

#define SRA_RTM_CHANGE 3
#define SRA_RTA_GATEWAY 2
#define SRA_RTA_IFP 16
#define SRA_RTA_IFA 32
#define SRA_RTF_UP 1
#define SRA_RTF_STATIC 0x800
#define SRA_RTF_IFSCOPE 0x1000000
#define SRA_RTV_MTU 0x1
#define SRA_RTV_RPIPE 0x8
#define SRA_RTV_SPIPE 0x10

typedef union { struct rt_msghdr aligned; unsigned char bytes[8192]; } SRARoute;
static int sequence;
static int appendAddress(SRARoute *route, unsigned bit, const struct sockaddr *address);
static int exchangeRoute(SRARoute *message, SRARoute *reply) {
    // XNU emits RTM_CHANGE replies with protocol 0; an AF_INET-only
    // routing socket can filter them out. Protocol 0 receives every family.
    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) { fprintf(stderr, "route-failure type=%u stage=socket pid=%d errno=%d\n", message->aligned.rtm_type, getpid(), errno); return -1; }
    struct rt_msghdr *h = &message->aligned;
    h->rtm_pid = getpid(); h->rtm_seq = ++sequence;
    h->rtm_errno = 0;
    int result = -1;
    const char *stage = "nonblocking";
    unsigned unmatched = 0;
    int64_t deadline = nowMS() + 1500;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) goto end;
    stage = "write";
    for (;;) {
        if (waitFD(fd, POLLOUT, deadline)) goto end;
        ssize_t written = write(fd, message->bytes, h->rtm_msglen);
        if (written == h->rtm_msglen) break;
        if (written < 0 && h->rtm_type == RTM_GET && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (written >= 0) errno = EIO;
        goto end; // Never resend a short or otherwise ambiguous route message.
    }
    stage = "wait-reply";
    while (waitFD(fd, POLLIN, deadline) == 0) {
        ssize_t count = read(fd, reply->bytes, sizeof(reply->bytes));
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if (count < (ssize_t)sizeof(struct rt_msghdr)) { errno = EPROTO; break; }
        struct rt_msghdr *r = &reply->aligned;
        if (r->rtm_pid != h->rtm_pid || r->rtm_seq != h->rtm_seq) {
            if (unmatched++ < 8) fprintf(stderr, "route-unmatched type=%u pid=%d expectedPid=%d seq=%d expectedSeq=%d\n", r->rtm_type, r->rtm_pid, h->rtm_pid, r->rtm_seq, h->rtm_seq);
            continue;
        }
        stage = "validate-reply";
        if (r->rtm_version != RTM_VERSION || r->rtm_type != h->rtm_type || r->rtm_msglen > count || r->rtm_msglen < sizeof(*r)) { errno = EPROTO; break; }
        if (r->rtm_errno) { errno = r->rtm_errno; break; }
        result = 0; break;
    }
end:;
    int saved = result ? errno : 0;
    if (result) fprintf(stderr, "route-failure type=%u stage=%s pid=%d seq=%d unmatched=%u errno=%d\n", h->rtm_type, stage, h->rtm_pid, h->rtm_seq, unmatched, saved);
    close(fd); errno = saved; return result;
}
static int readRoute(struct in_addr address, SRARoute *reply) {
    SRARoute request = {0};
    request.aligned.rtm_msglen = sizeof(struct rt_msghdr);
    request.aligned.rtm_version = RTM_VERSION;
    request.aligned.rtm_type = RTM_GET;
    struct sockaddr_in destination = { .sin_len = sizeof(destination), .sin_family = AF_INET, .sin_addr = address };
    struct sockaddr_dl ifp = { .sdl_len = (uint8_t)offsetof(struct sockaddr_dl, sdl_data), .sdl_family = AF_LINK };
    struct sockaddr_in ifa = { .sin_len = sizeof(ifa), .sin_family = AF_INET };
    if (appendAddress(&request, RTA_DST, (const struct sockaddr *)&destination) ||
        appendAddress(&request, SRA_RTA_IFP, (const struct sockaddr *)&ifp) ||
        appendAddress(&request, SRA_RTA_IFA, (const struct sockaddr *)&ifa)) return -1;
    return exchangeRoute(&request, reply);
}
static const struct sockaddr *routeAddress(const SRARoute *route, unsigned bit) {
    if (!route || route->aligned.rtm_msglen < sizeof(struct rt_msghdr) || route->aligned.rtm_msglen > sizeof(route->bytes)) return NULL;
    size_t offset = sizeof(struct rt_msghdr);
    for (unsigned i = 1; i && i <= bit; i <<= 1) {
        if (!(route->aligned.rtm_addrs & i)) continue;
        if (offset + 2 > route->aligned.rtm_msglen) return NULL;
        const struct sockaddr *sa = (const void *)(route->bytes + offset);
        if (sa->sa_len == 1 || (!sa->sa_len && i != 4u && i != 8u)) return NULL;
        size_t size = sa->sa_len ? (sa->sa_len + 3u) & ~3u : 4u;
        if (offset + size > route->aligned.rtm_msglen) return NULL;
        if (i == bit) return sa;
        offset += size;
    }
    return NULL;
}
// The SDK fallback stores rt_metrics as 14 ABI words; use memcpy for
// compatibility with both that fallback and the public named-field struct.
static uint32_t metricWord(const SRARoute *route, unsigned index) {
    uint32_t value = 0;
    if (index < sizeof(route->aligned.rtm_rmx) / sizeof(value))
        memcpy(&value, (const unsigned char *)&route->aligned.rtm_rmx + index * sizeof(value), sizeof(value));
    return value;
}
static void printRouteShape(const SRARoute *route) {
    printf("routeShape flags=0x%x addrs=0x%x index=%u msglen=%u", (unsigned)route->aligned.rtm_flags, (unsigned)route->aligned.rtm_addrs, (unsigned)route->aligned.rtm_index, (unsigned)route->aligned.rtm_msglen);
    for (unsigned bit = 1; bit <= SRA_RTA_IFA; bit <<= 1) {
        const struct sockaddr *sa = routeAddress(route, bit);
        if (sa) printf(" addr%u_family=%u_len=%u", bit, (unsigned)sa->sa_family, (unsigned)sa->sa_len);
    }
    printf(" mtu=%u metricLocks=0x%x recvpipe=%u sendpipe=%u\n", metricWord(route, 1), metricWord(route, 0), metricWord(route, 4), metricWord(route, 5)); fflush(stdout);
}
static bool sameRoute(const SRARoute *a, const SRARoute *b) {
    const unsigned supportedAddresses = RTA_DST | SRA_RTA_GATEWAY | 4u | 8u | SRA_RTA_IFP | SRA_RTA_IFA;
    if (((unsigned)a->aligned.rtm_addrs | (unsigned)b->aligned.rtm_addrs) & ~supportedAddresses) return false;
    if (a->aligned.rtm_addrs != b->aligned.rtm_addrs) return false;
    // Ignore volatile counters; compare configuration changed by interface callbacks.
    if (metricWord(a, 0) != metricWord(b, 0) || metricWord(a, 1) != metricWord(b, 1) || metricWord(a, 4) != metricWord(b, 4) || metricWord(a, 5) != metricWord(b, 5)) return false;
    const unsigned mask = ~(unsigned)0x40; // RTF_DONE is a reply status.
    if (a->aligned.rtm_index != b->aligned.rtm_index ||
        ((unsigned)a->aligned.rtm_flags & mask) != ((unsigned)b->aligned.rtm_flags & mask)) return false;
    for (unsigned bit = 1; bit <= SRA_RTA_IFA; bit <<= 1) {
        const struct sockaddr *x = routeAddress(a, bit), *y = routeAddress(b, bit);
        if (a->aligned.rtm_addrs & bit) {
            if (!x || !y || x->sa_len < 2 || y->sa_len < 2) return false;
        }
        if (!!x != !!y) return false;
        if (x && (x->sa_len != y->sa_len || memcmp(x, y, x->sa_len))) return false;
    }
    return true;
}
static int appendAddress(SRARoute *route, unsigned bit, const struct sockaddr *address) {
    if (!address || address->sa_len < 2) { errno = EINVAL; return -1; }
    size_t size = (address->sa_len + 3u) & ~3u;
    if (route->aligned.rtm_msglen + size > sizeof(route->bytes)) { errno = EMSGSIZE; return -1; }
    memcpy(route->bytes + route->aligned.rtm_msglen, address, address->sa_len);
    route->aligned.rtm_msglen += size; route->aligned.rtm_addrs |= bit;
    return 0;
}
static int buildRestoreRequest(const SRARoute *original, SRARoute *output) {
    const unsigned required = RTA_DST | SRA_RTA_GATEWAY | SRA_RTA_IFP | SRA_RTA_IFA;
    if ((original->aligned.rtm_addrs & required) != required ||
        (original->aligned.rtm_addrs & ~0x3f) || !metricWord(original, 1)) {
        errno = EINVAL; return -1;
    }
    SRARoute request = {0};
    request.aligned.rtm_msglen = sizeof(struct rt_msghdr);
    request.aligned.rtm_version = RTM_VERSION;
    request.aligned.rtm_type = SRA_RTM_CHANGE;
    request.aligned.rtm_index = (original->aligned.rtm_flags & SRA_RTF_IFSCOPE) ? original->aligned.rtm_index : 0;
    request.aligned.rtm_flags = original->aligned.rtm_flags & ~0x40; // no reply-only RTF_DONE
    request.aligned.rtm_inits = SRA_RTV_MTU | SRA_RTV_RPIPE | SRA_RTV_SPIPE;
    request.aligned.rtm_rmx = original->aligned.rtm_rmx;
    for (unsigned bit = 1; bit <= SRA_RTA_IFA; bit <<= 1) {
        const struct sockaddr *sa = routeAddress(original, bit);
        if (sa && appendAddress(&request, bit, sa)) return -1;
    }
    SRARoute normalized = request;
    normalized.aligned.rtm_index = original->aligned.rtm_index;
    if (!sameRoute(original, &normalized)) { errno = EPROTO; return -1; }
    *output = request;
    return 0;
}
static int buildTemporaryRequest(const SRARoute *original, struct in_addr address, const struct sockaddr_dl *loopLink, SRARoute *output) {
    const struct sockaddr *destination = routeAddress(original, RTA_DST);
    SRARoute change = {0};
    change.aligned.rtm_msglen = sizeof(struct rt_msghdr);
    change.aligned.rtm_version = RTM_VERSION;
    change.aligned.rtm_type = SRA_RTM_CHANGE;
    change.aligned.rtm_flags = original->aligned.rtm_flags & ~0x40;
    struct sockaddr_in source = { .sin_len = sizeof(source), .sin_family = AF_INET, .sin_addr = address };
    if (appendAddress(&change, RTA_DST, destination) || appendAddress(&change, SRA_RTA_GATEWAY, (const void *)loopLink) || appendAddress(&change, SRA_RTA_IFP, (const void *)loopLink) || appendAddress(&change, SRA_RTA_IFA, (const void *)&source)) return -1;
    *output = change;
    return 0;
}
typedef struct { SRARoute states[3]; unsigned count; } SRARecoveryPlan;
static int snapshotWithAddresses(const SRARoute *base, const struct sockaddr *gateway, const struct sockaddr *ifp, const struct sockaddr *ifa, unsigned index, uint32_t mtu, SRARoute *output) {
    const unsigned required = RTA_DST | SRA_RTA_GATEWAY | SRA_RTA_IFP | SRA_RTA_IFA;
    if (base->aligned.rtm_addrs != required || !mtu) { errno = EINVAL; return -1; }
    SRARoute snapshot = {0};
    snapshot.aligned = base->aligned;
    snapshot.aligned.rtm_msglen = sizeof(struct rt_msghdr);
    snapshot.aligned.rtm_addrs = 0;
    snapshot.aligned.rtm_index = index;
    memcpy((unsigned char *)&snapshot.aligned.rtm_rmx + sizeof(uint32_t), &mtu, sizeof(mtu));
    if (appendAddress(&snapshot, RTA_DST, routeAddress(base, RTA_DST)) || appendAddress(&snapshot, SRA_RTA_GATEWAY, gateway) || appendAddress(&snapshot, SRA_RTA_IFP, ifp) || appendAddress(&snapshot, SRA_RTA_IFA, ifa)) return -1;
    *output = snapshot; return 0;
}
static int buildRecoveryPlan(const SRARoute *original, const struct sockaddr_dl *loopLink, const struct sockaddr_in *loopAddress, uint32_t loopMTU, SRARecoveryPlan *plan) {
    if (!loopLink || loopLink->sdl_family != AF_LINK || !loopLink->sdl_index || loopLink->sdl_index == original->aligned.rtm_index || !loopAddress || loopAddress->sin_family != AF_INET || (ntohl(loopAddress->sin_addr.s_addr) >> 24) != 127 || !loopMTU) { errno = EINVAL; return -1; }
    memset(plan, 0, sizeof(*plan));
    const struct sockaddr *gateway = (const void *)loopLink;
    const struct sockaddr *oldIFP = routeAddress(original, SRA_RTA_IFP), *oldIFA = routeAddress(original, SRA_RTA_IFA);
    uint32_t originalMTU = metricWord(original, 1);
    uint32_t expectedMTU = (metricWord(original, 0) & SRA_RTV_MTU) ? originalMTU : loopMTU;
    // Ordered kernel stages: gateway replaced before interface selection.
    if (snapshotWithAddresses(original, gateway, oldIFP, oldIFA, original->aligned.rtm_index, originalMTU, &plan->states[0]) ||
        snapshotWithAddresses(original, gateway, (const void *)loopLink, oldIFA, loopLink->sdl_index, expectedMTU, &plan->states[1]) ||
        snapshotWithAddresses(original, gateway, (const void *)loopLink, (const void *)loopAddress, loopLink->sdl_index, loopMTU, &plan->states[2])) return -1;
    // lo_rtrequest overwrites MTU and both pipes even when metrics are locked.
    uint32_t pipe = 3u * 16384u; // xnu-8792.81.2 if_loop.c: 3 * LOMTU, not 3 * current MTU.
    memcpy((unsigned char *)&plan->states[2].aligned.rtm_rmx + 4 * sizeof(uint32_t), &pipe, sizeof(pipe));
    memcpy((unsigned char *)&plan->states[2].aligned.rtm_rmx + 5 * sizeof(uint32_t), &pipe, sizeof(pipe));
    plan->count = 3; return 0;
}
static bool matchesRecoveryPlan(const SRARoute *route, const SRARecoveryPlan *plan) {
    for (unsigned i = 0; i < plan->count && i < 3; ++i) if (sameRoute(route, &plan->states[i])) return true;
    return false;
}
typedef int (*SRAReadRoute)(struct in_addr, SRARoute *);
typedef int (*SRAExchangeRoute)(SRARoute *, SRARoute *);
static int restoreRouteWithIO(struct in_addr address, const SRARoute *original, const SRARecoveryPlan *plan, SRAReadRoute readFunction, SRAExchangeRoute exchangeFunction) {
    SRARoute current = {0};
    int readResult = -1;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        readResult = readFunction(address, &current);
        if (!readResult) break;
    }
    if (readResult) return -1;
    if (sameRoute(&current, original)) return 0;
    if (!matchesRecoveryPlan(&current, plan)) {
        fputs("restore conflict: current route differs from temporary plan; no write.\n", stderr);
        errno = ESTALE; return -1;
    }
    SRARoute request = {0}, reply = {0};
    if (buildRestoreRequest(original, &request)) return -1;
    int exchangeResult = exchangeFunction(&request, &reply);
    int exchangeError = exchangeResult ? errno : 0;
    int readError = 0; bool verified = false;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        readResult = readFunction(address, &current);
        readError = readResult ? errno : 0;
        verified = !readResult && sameRoute(&current, original);
        printf("restore verifyAttempt=%u readResult=%d readErrno=%d verified=%d\n", attempt + 1, readResult, readError, verified);
        if (verified || !readResult) break;
    }
    printf("restore exchangeResult=%d exchangeErrno=%d readResult=%d readErrno=%d verified=%d\n", exchangeResult, exchangeError, readResult, readError, verified); fflush(stdout);
    if (!verified) { errno = readResult ? readError : EIO; return -1; }
    return 0;
}
static int restoreRoute(struct in_addr address, const SRARoute *original, const SRARecoveryPlan *plan) {
    return restoreRouteWithIO(address, original, plan, readRoute, exchangeRoute);
}
static struct {
    SRARoute before, after, sent;
    unsigned reads, writes, failReads, postReads, failPostReads;
    bool exchangeFails, finalReadFails;
} fixture;
static int fixtureRead(struct in_addr address, SRARoute *reply) {
    (void)address; ++fixture.reads;
    if (fixture.writes) ++fixture.postReads;
    if (fixture.reads <= fixture.failReads || (fixture.writes && (fixture.finalReadFails || fixture.postReads <= fixture.failPostReads))) { errno = ETIMEDOUT; return -1; }
    *reply = fixture.writes ? fixture.after : fixture.before;
    return 0;
}
static int fixtureExchange(SRARoute *request, SRARoute *reply) {
    ++fixture.writes; fixture.sent = *request; *reply = *request;
    if (fixture.exchangeFails) { errno = ETIMEDOUT; return -1; }
    return 0;
}
static int reapGuardian(pid_t child, int *status) {
    pid_t result;
    do { result = waitpid(child, status, 0); } while (result < 0 && errno == EINTR);
    return result == child ? 0 : -1;
}
static int lifecycleFixture(struct in_addr address, const SRARoute *original, const SRARecoveryPlan *plan, bool conflict) {
    int channel[2];
    if (pipe(channel)) return -1;
    fflush(NULL);
    pid_t child = fork();
    if (child < 0) { int saved = errno; close(channel[0]); close(channel[1]); errno = saved; return -1; }
    if (!child) {
        close(channel[0]);
        memset(&fixture, 0, sizeof(fixture));
        fixture.before = plan->states[2]; fixture.after = fixture.before; fixture.exchangeFails = true;
        int rc = restoreRouteWithIO(address, original, plan, fixtureRead, fixtureExchange);
        struct { int result, error; unsigned writes; } report = {rc, rc ? errno : 0, fixture.writes};
        ssize_t sent = write(channel[1], &report, sizeof(report));
        close(channel[1]);
        _exit(sent == sizeof(report) && rc != 0 && report.error == EIO && report.writes == 1 ? 2 : 3);
    }
    close(channel[1]);
    int status = 0;
    int reaped = reapGuardian(child, &status);
    struct { int result, error; unsigned writes; } report = {0};
    ssize_t received = read(channel[0], &report, sizeof(report)); close(channel[0]);
    if (reaped || received != sizeof(report) || !WIFEXITED(status) || WEXITSTATUS(status) != 2 || report.result == 0 || report.error != EIO || report.writes != 1) return -1;
    // Parent's independent simulated observation, not inherited child mutations.
    memset(&fixture, 0, sizeof(fixture)); fixture.before = plan->states[2]; fixture.after = *original;
    if (conflict) fixture.before.aligned.rtm_index = 9;
    int rc = restoreRouteWithIO(address, original, plan, fixtureRead, fixtureExchange);
    int error = rc ? errno : 0;
    bool passed = conflict ? (rc != 0 && error == ESTALE && fixture.writes == 0) : (rc == 0 && fixture.writes == 1 && fixture.reads == 2);
    printf("recovery-self-test case=lifecycle-%s passed=%d guardianReaped=1 childMockWrites=%u parentMockWrites=%u realRouteWrites=0\n", conflict ? "conflict" : "takeover", passed, report.writes, fixture.writes);
    return passed ? 0 : -1;
}
// Read both dependencies again immediately before the owning guardian may write.
// This detects drift; routing sockets do not offer an atomic compare-and-change.
static int verifyBaselines(struct in_addr address, const SRARoute *original, struct in_addr loopAddress, const SRARoute *loop, SRAReadRoute readFunction, const char **stage) {
    SRARoute current = {0};
    *stage = "initial-read";
    if (readFunction(address, &current)) return -1;
    if (!sameRoute(&current, original)) { *stage = "baseline-mismatch"; errno = ESTALE; return -1; }
    *stage = "loopback-baseline-read";
    if (readFunction(loopAddress, &current)) return -1;
    if (!sameRoute(&current, loop)) { *stage = "loopback-baseline-mismatch"; errno = ESTALE; return -1; }
    return 0;
}
static struct { SRARoute routes[2]; unsigned calls, failAt; } baselineFixture;
static int baselineFixtureRead(struct in_addr address, SRARoute *output) {
    (void)address;
    unsigned call = ++baselineFixture.calls;
    if (call == baselineFixture.failAt) { errno = ETIMEDOUT; return -1; }
    if (call > 2) { errno = EPROTO; return -1; }
    *output = baselineFixture.routes[call - 1]; return 0;
}
static bool baselineAddresses(const SRARoute *route, struct in_addr address, unsigned index) {
    if (!index || route->aligned.rtm_index != index || route->aligned.rtm_addrs != 0x33) return false;
    const unsigned bits[] = {RTA_DST, SRA_RTA_GATEWAY, SRA_RTA_IFA};
    for (unsigned i = 0; i < 3; ++i) {
        const struct sockaddr_in *sa = (const void *)routeAddress(route, bits[i]);
        if (!sa || sa->sin_len != sizeof(*sa) || sa->sin_family != AF_INET || sa->sin_port || sa->sin_addr.s_addr != address.s_addr) return false;
    }
    const struct sockaddr_dl *link = (const void *)routeAddress(route, SRA_RTA_IFP);
    if (!link || link->sdl_family != AF_LINK || link->sdl_len < offsetof(struct sockaddr_dl, sdl_data) || link->sdl_len > sizeof(*link) || link->sdl_index != index) return false;
    return (unsigned)link->sdl_nlen + link->sdl_alen + link->sdl_slen <= link->sdl_len - offsetof(struct sockaddr_dl, sdl_data);
}
static bool experimentalProfile(const SRARoute *route, unsigned cellularAddresses, bool wifiIPv4) {
    return cellularAddresses == 1 && !wifiIPv4 &&
        ((unsigned)route->aligned.rtm_flags & ~0x40u) == 0x10200005u &&
        route->aligned.rtm_addrs == 0x33 && metricWord(route, 0) == 0 &&
        metricWord(route, 1) == 1500 && metricWord(route, 4) == 49152 && metricWord(route, 5) == 49152;
}
static int recoverySelfTest(void) {
    struct in_addr address = { .s_addr = htonl(0xc0000201) };
    struct sockaddr_in dst = { .sin_len = sizeof(dst), .sin_family = AF_INET, .sin_addr = address };
    struct sockaddr_dl link = { .sdl_len = 8, .sdl_family = AF_LINK, .sdl_index = 2 };
    SRARoute original = {0};
    original.aligned.rtm_msglen = sizeof(struct rt_msghdr);
    original.aligned.rtm_version = RTM_VERSION;
    original.aligned.rtm_flags = SRA_RTF_UP | RTF_HOST;
    original.aligned.rtm_index = 2;
    uint32_t mtu = 1500;
    memcpy((unsigned char *)&original.aligned.rtm_rmx + sizeof(uint32_t), &mtu, sizeof(mtu));
    if (appendAddress(&original, RTA_DST, (void *)&dst) || appendAddress(&original, SRA_RTA_GATEWAY, (void *)&dst) || appendAddress(&original, SRA_RTA_IFP, (void *)&link) || appendAddress(&original, SRA_RTA_IFA, (void *)&dst)) return 1;
    struct sockaddr_dl loopLink = { .sdl_len = 8, .sdl_family = AF_LINK, .sdl_index = 1 };
    SRARoute temporaryRequest = {0};
    if (buildTemporaryRequest(&original, address, &loopLink, &temporaryRequest)) return 1;
    struct sockaddr_in loopAddress = { .sin_len = sizeof(loopAddress), .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001) };
    SRARecoveryPlan plan = {0};
    if (buildRecoveryPlan(&original, &loopLink, &loopAddress, 16384, &plan)) return 1;
    SRARoute temporary = plan.states[1];
    const char *names[] = {"already-original", "three-read-failures", "conflict", "restore", "ack-timeout-restored", "ack-timeout-unchanged", "final-read-failure", "retry-then-restore", "zero-mtu", "changed-locks", "reply-done", "wrong-mtu", "gateway-conflict", "ifa-conflict", "flag-conflict", "extra-address", "loopback-ifa", "gateway-only", "verify-retry", "wrong-loopback-ifa"};
    unsigned failures = 0;
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        memset(&fixture, 0, sizeof(fixture)); fixture.before = temporary; fixture.after = original;
        int expectedError = 0; unsigned expectedWrites = 1, expectedReads = 2;
        if (i == 0) { fixture.before = original; expectedWrites = 0; expectedReads = 1; }
        if (i == 1) { fixture.failReads = 3; expectedError = ETIMEDOUT; expectedWrites = 0; expectedReads = 3; }
        if (i == 2) { fixture.before.aligned.rtm_index = 9; expectedError = ESTALE; expectedWrites = 0; expectedReads = 1; }
        if (i == 4 || i == 5) fixture.exchangeFails = true;
        if (i == 5) { fixture.after = temporary; expectedError = EIO; }
        if (i == 6) { fixture.finalReadFails = true; expectedError = ETIMEDOUT; expectedReads = 4; }
        if (i == 7) { fixture.failReads = 2; expectedReads = 4; }
        if (i == 8 || i == 9) {
            uint32_t value = i == 8 ? 0 : 1;
            memcpy((unsigned char *)&fixture.before.aligned.rtm_rmx + (i == 8 ? sizeof(uint32_t) : 0), &value, sizeof(value));
            expectedError = ESTALE; expectedWrites = 0; expectedReads = 1;
        }
        if (i == 10) fixture.before.aligned.rtm_flags |= 0x40;
        if (i == 11) {
            uint32_t loopMTU = 1500;
            memcpy((unsigned char *)&fixture.before.aligned.rtm_rmx + sizeof(uint32_t), &loopMTU, sizeof(loopMTU));
            expectedError = ESTALE; expectedWrites = 0; expectedReads = 1;
        }
        if (i >= 12 && i <= 15) {
            if (i == 12) ((struct sockaddr_dl *)(void *)routeAddress(&fixture.before, SRA_RTA_GATEWAY))->sdl_index = 9;
            if (i == 13) ((struct sockaddr_in *)(void *)routeAddress(&fixture.before, SRA_RTA_IFA))->sin_addr.s_addr ^= htonl(1);
            if (i == 14) fixture.before.aligned.rtm_flags ^= SRA_RTF_STATIC;
            if (i == 15 && appendAddress(&fixture.before, 64u, (void *)&dst)) return 1;
            expectedError = ESTALE; expectedWrites = 0; expectedReads = 1;
        }
        if (i == 16) fixture.before = plan.states[2];
        if (i == 17) fixture.before = plan.states[0];
        if (i == 18) { fixture.failPostReads = 2; expectedReads = 4; }
        if (i == 19) {
            fixture.before = plan.states[2];
            ((struct sockaddr_in *)(void *)routeAddress(&fixture.before, SRA_RTA_IFA))->sin_addr.s_addr ^= htonl(1);
            expectedError = ESTALE; expectedWrites = 0; expectedReads = 1;
        }
        errno = 0;
        int rc = restoreRouteWithIO(address, &original, &plan, fixtureRead, fixtureExchange);
        int error = rc ? errno : 0;
        bool passed = (rc == 0) == (expectedError == 0) && error == expectedError && fixture.writes == expectedWrites && fixture.reads == expectedReads;
        if (fixture.writes) {
            SRARoute normalized = fixture.sent; normalized.aligned.rtm_index = original.aligned.rtm_index;
            passed = passed && fixture.sent.aligned.rtm_type == SRA_RTM_CHANGE && sameRoute(&normalized, &original);
        }
        printf("recovery-self-test case=%s passed=%d reads=%u mockWrites=%u errno=%d\n", names[i], passed, fixture.reads, fixture.writes, error);
        if (!passed) ++failures;
    }
    memset(&fixture, 0, sizeof(fixture)); fixture.before = temporary; fixture.after = temporary; fixture.exchangeFails = true;
    int first = restoreRouteWithIO(address, &original, &plan, fixtureRead, fixtureExchange);
    bool firstFailed = first != 0 && errno == EIO && fixture.writes == 1;
    memset(&fixture, 0, sizeof(fixture)); fixture.before = temporary; fixture.after = original;
    int second = restoreRouteWithIO(address, &original, &plan, fixtureRead, fixtureExchange);
    bool fallbackPassed = firstFailed && second == 0 && fixture.reads == 2 && fixture.writes == 1;
    printf("recovery-self-test case=serial-fallback passed=%d realRouteWrites=0\n", fallbackPassed);
    if (!fallbackPassed) ++failures;
    for (unsigned word = 4; word <= 5; ++word) {
        memset(&fixture, 0, sizeof(fixture)); fixture.before = plan.states[2]; fixture.after = original;
        uint32_t wrong = metricWord(&fixture.before, word) + 1;
        memcpy((unsigned char *)&fixture.before.aligned.rtm_rmx + word * sizeof(uint32_t), &wrong, sizeof(wrong));
        int rc = restoreRouteWithIO(address, &original, &plan, fixtureRead, fixtureExchange);
        bool passed = rc != 0 && errno == ESTALE && fixture.writes == 0;
        printf("recovery-self-test case=pipe-conflict-%u passed=%d realRouteWrites=0\n", word, passed);
        if (!passed) ++failures;
    }
    SRARoute locked = original; uint32_t lock = SRA_RTV_MTU | SRA_RTV_RPIPE | SRA_RTV_SPIPE;
    memcpy(&locked.aligned.rtm_rmx, &lock, sizeof(lock));
    SRARecoveryPlan lockedPlan = {0}; SRARoute lockedRestore = {0};
    bool lockedPassed = !buildRecoveryPlan(&locked, &loopLink, &loopAddress, 16384, &lockedPlan) &&
        metricWord(&lockedPlan.states[1], 1) == mtu && metricWord(&lockedPlan.states[2], 1) == 16384 &&
        metricWord(&lockedPlan.states[2], 4) == 49152 && metricWord(&lockedPlan.states[2], 5) == 49152 &&
        !buildRestoreRequest(&locked, &lockedRestore) && lockedRestore.aligned.rtm_inits == lock &&
        metricWord(&lockedRestore, 0) == lock && metricWord(&lockedRestore, 4) == metricWord(&locked, 4) && metricWord(&lockedRestore, 5) == metricWord(&locked, 5);
    printf("recovery-self-test case=locked-loop-callback passed=%d realRouteWrites=0\n", lockedPassed);
    if (!lockedPassed) ++failures;
    SRARoute profile = original; profile.aligned.rtm_flags = 0x10200045;
    uint32_t profilePipe = 49152;
    memcpy((unsigned char *)&profile.aligned.rtm_rmx + 4 * sizeof(uint32_t), &profilePipe, sizeof(profilePipe));
    memcpy((unsigned char *)&profile.aligned.rtm_rmx + 5 * sizeof(uint32_t), &profilePipe, sizeof(profilePipe));
    bool profilePassed = experimentalProfile(&profile, 1, false) && !experimentalProfile(&profile, 2, false) && !experimentalProfile(&profile, 1, true);
    profile.aligned.rtm_flags |= 2; // An indirect route must never qualify.
    profilePassed = profilePassed && !experimentalProfile(&profile, 1, false);
    printf("recovery-self-test case=experimental-profile passed=%d realRouteWrites=0\n", profilePassed);
    if (!profilePassed) ++failures;
    SRARoute malformed = original;
    malformed.aligned.rtm_msglen = sizeof(struct rt_msghdr);
    bool parserPassed = !sameRoute(&malformed, &malformed) && !baselineAddresses(&malformed, address, 2);
    malformed = original; malformed.bytes[sizeof(struct rt_msghdr)] = 0;
    parserPassed = parserPassed && !sameRoute(&malformed, &malformed) && !routeAddress(&malformed, SRA_RTA_IFA);
    malformed = original; malformed.bytes[sizeof(struct rt_msghdr)] = 1;
    parserPassed = parserPassed && !routeAddress(&malformed, SRA_RTA_IFA);
    malformed = original; malformed.aligned.rtm_msglen = sizeof(malformed.bytes) + 1;
    parserPassed = parserPassed && !routeAddress(&malformed, RTA_DST);
    printf("recovery-self-test case=malformed-route passed=%d realRouteWrites=0\n", parserPassed);
    if (!parserPassed) ++failures;
    bool addressPassed = baselineAddresses(&original, address, 2) && !baselineAddresses(&original, address, 1);
    malformed = original;
    struct sockaddr_in *wrongGateway = (void *)routeAddress(&malformed, SRA_RTA_GATEWAY);
    wrongGateway->sin_addr.s_addr ^= htonl(1);
    addressPassed = addressPassed && !baselineAddresses(&malformed, address, 2);
    printf("recovery-self-test case=baseline-addresses passed=%d realRouteWrites=0\n", addressPassed);
    if (!addressPassed) ++failures;
    const char *baselineNames[] = {"stable", "cell-read-failure", "loop-read-failure", "cell-drift", "loop-drift"};
    for (unsigned i = 0; i < 5; ++i) {
        memset(&baselineFixture, 0, sizeof(baselineFixture));
        baselineFixture.routes[0] = original; baselineFixture.routes[1] = plan.states[2];
        if (i == 1 || i == 2) baselineFixture.failAt = i;
        if (i == 3) baselineFixture.routes[0].aligned.rtm_index = 9;
        if (i == 4) baselineFixture.routes[1].aligned.rtm_index = 9;
        const char *stage = NULL; errno = 0;
        int rc = verifyBaselines(address, &original, loopAddress.sin_addr, &plan.states[2], baselineFixtureRead, &stage);
        int saved = rc ? errno : 0;
        const char *expectedStage = i == 1 ? "initial-read" : i == 3 ? "baseline-mismatch" : i == 4 ? "loopback-baseline-mismatch" : "loopback-baseline-read";
        bool passed = (rc == 0) == (i == 0) && saved == (i == 0 ? 0 : i <= 2 ? ETIMEDOUT : ESTALE) && baselineFixture.calls == ((i == 1 || i == 3) ? 1u : 2u) && !strcmp(stage, expectedStage);
        printf("recovery-self-test case=baseline-%s passed=%d reads=%u realRouteWrites=0\n", baselineNames[i], passed, baselineFixture.calls);
        if (!passed) ++failures;
    }
    if (lifecycleFixture(address, &original, &plan, false)) ++failures;
    if (lifecycleFixture(address, &original, &plan, true)) ++failures;
    printf("recovery-self-test failures=%u realRouteWrites=0\n", failures);
    return failures ? 1 : 0;
}
int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc == 2 && !strcmp(argv[1], "--recovery-self-test")) return recoverySelfTest();
        bool apply = argc == 2 && !strcmp(argv[1], "--apply-temporary");
        if (apply) {
            fputs("Mutation disabled pending route message and guardian review; use --preflight.\n", stderr);
            return 78;
        }
        bool forkCheck = argc == 2 && !strcmp(argv[1], "--fork-readonly");
        bool guardianTimeout = argc == 2 && !strcmp(argv[1], "--guardian-readonly-timeout");
        bool guardianCheck = guardianTimeout || (argc == 2 && !strcmp(argv[1], "--guardian-readonly"));
        if (argc > 2 || (argc == 2 && !apply && !forkCheck && !guardianCheck && strcmp(argv[1], "--preflight"))) return 64;
        struct in_addr address = {0}; unsigned cellularIndex = 0;
        unsigned cellularAddresses = 0; bool wifiIPv4 = false;
        struct sockaddr_dl loopLink = {0};
        struct ifaddrs *items = NULL;
        if (getifaddrs(&items)) return 1;
        for (struct ifaddrs *p = items; p; p = p->ifa_next) {
            if (!p->ifa_name || !p->ifa_addr || !(p->ifa_flags & IFF_UP)) continue;
            if (!strcmp(p->ifa_name, "lo0") && p->ifa_addr->sa_family == AF_LINK && p->ifa_addr->sa_len <= sizeof(loopLink)) memcpy(&loopLink, p->ifa_addr, p->ifa_addr->sa_len);
            if (!strcmp(p->ifa_name, "en0") && p->ifa_addr->sa_family == AF_INET) wifiIPv4 = true;
            if (!strncmp(p->ifa_name, "pdp_ip", 6) && p->ifa_addr->sa_family == AF_INET) {
                ++cellularAddresses;
                struct in_addr found = ((struct sockaddr_in *)p->ifa_addr)->sin_addr;
                if (address.s_addr && address.s_addr != found.s_addr) { freeifaddrs(items); fputs("Multiple cellular IPv4 addresses; no change.\n", stderr); return 1; }
                address = found; cellularIndex = if_nametoindex(p->ifa_name);
            }
        }
        freeifaddrs(items);
        if (!address.s_addr || !cellularIndex || !loopLink.sdl_len) return 1;
        SRARoute original = {0};
        if (readRoute(address, &original)) { perror("preflight route"); return 1; }
        printRouteShape(&original);
        SRARoute restorePlan = {0};
        if (buildRestoreRequest(&original, &restorePlan)) { perror("restore-plan"); return 1; }
        printf("restorePlan sent=0 inits=0x%x\n", restorePlan.aligned.rtm_inits);
        printRouteShape(&restorePlan);
        const struct sockaddr_in *destination = (const void *)routeAddress(&original, RTA_DST);
        if (!(original.aligned.rtm_flags & RTF_HOST) || original.aligned.rtm_index != cellularIndex || !destination || destination->sin_len < sizeof(*destination) || destination->sin_family != AF_INET || destination->sin_addr.s_addr != address.s_addr) {
            fputs("Unexpected original route; no change.\n", stderr); return 1;
        }
        bool eligible = experimentalProfile(&original, cellularAddresses, wifiIPv4) && baselineAddresses(&original, address, cellularIndex);
        printf("experimentEligibility eligible=%d cellularAddresses=%u wifiIPv4=%d routeWrites=0\n", eligible, cellularAddresses, wifiIPv4); fflush(stdout);
        if (apply && !eligible) { fputs("Experimental baseline outside reviewed profile; no change.\n", stderr); return 78; }
        char host[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &address, host, sizeof(host));
        printf("preflight destination=%s originalIndex=%u temporaryIndex=%u apply=%d\n", host, original.aligned.rtm_index, loopLink.sdl_index, apply); fflush(stdout);
        if (forkCheck) {
            pid_t (*forkFunction)(void) = (pid_t (*)(void))dlsym(RTLD_DEFAULT, "fork");
            if (!forkFunction) return 1;
            fflush(NULL);
            pid_t child = forkFunction();
            if (child < 0) { perror("fork-readonly"); return 1; }
            if (!child) {
                SRARoute childRoute = {0};
                int rc = readRoute(address, &childRoute), saved = rc ? errno : 0;
                bool matches = !rc && sameRoute(&original, &childRoute);
                printf("fork-readonly childPid=%d parentPid=%d queryResult=%d queryErrno=%d sameRoute=%d\n", getpid(), getppid(), rc, saved, matches);
                fflush(stdout); _exit(matches ? 0 : 1);
            }
            int status = 0;
            if (waitpid(child, &status, 0) < 0) return 1;
            printf("fork-readonly expectedChildPid=%d exit=%d\n", child, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
            return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        }
        if (!apply && !guardianCheck) return 0;
        if (apply && geteuid()) { fputs("Root required for explicitly requested temporary change.\n", stderr); return 77; }
        SRARoute change = {0};
        if (buildTemporaryRequest(&original, address, &loopLink, &change)) return 1;
        struct in_addr loopDestination = { .s_addr = htonl(0x7f000001) };
        SRARoute loopSnapshot = {0};
        if (readRoute(loopDestination, &loopSnapshot)) return 1;
        const struct sockaddr *observedIFP = routeAddress(&loopSnapshot, SRA_RTA_IFP);
        const struct sockaddr *observedIFA = routeAddress(&loopSnapshot, SRA_RTA_IFA);
        if (loopSnapshot.aligned.rtm_index != loopLink.sdl_index || !observedIFP || observedIFP->sa_family != AF_LINK || observedIFP->sa_len < offsetof(struct sockaddr_dl, sdl_data) || observedIFP->sa_len > sizeof(loopLink) || !observedIFA || observedIFA->sa_family != AF_INET || observedIFA->sa_len != sizeof(struct sockaddr_in)) { errno = EPROTO; return 1; }
        struct sockaddr_dl observedLink = {0}; memcpy(&observedLink, observedIFP, observedIFP->sa_len);
        struct sockaddr_in observedAddress = {0}; memcpy(&observedAddress, observedIFA, sizeof(observedAddress));
        // Gateway bytes come from the request; GET's IFP bytes are captured independently.
        if (observedLink.sdl_index != loopLink.sdl_index || observedLink.sdl_len != loopLink.sdl_len || memcmp(&observedLink, &loopLink, loopLink.sdl_len)) { fputs("Loopback link snapshot mismatch; no change.\n", stderr); return 1; }
        SRARecoveryPlan recoveryPlan = {0};
        if (buildRecoveryPlan(&original, &observedLink, &observedAddress, metricWord(&loopSnapshot, 1), &recoveryPlan)) return 1;
        printf("recoveryPlan states=%u loopIndex=%u loopMTU=%u routeWrites=0\n", recoveryPlan.count, observedLink.sdl_index, metricWord(&loopSnapshot, 1)); fflush(stdout);
        // Child owns mutation and restoration. It never calls Foundation after fork.
        // Parent waits for a verified change, tests briefly, then requests restore.
        int ready[2], done[2]; if (pipe(ready)) return 1;
        if (pipe(done)) { close(ready[0]); close(ready[1]); return 1; }
        pid_t (*spawnGuardian)(void) = (pid_t (*)(void))dlsym(RTLD_DEFAULT, "fork");
        if (!spawnGuardian) { fputs("No independent guardian support; no change.\n", stderr); return 1; }
        pid_t guardian = spawnGuardian();
        if (guardian < 0) return 1;
        if (guardian == 0) {
            signal(SIGPIPE, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGTERM, SIG_IGN);
            close(ready[0]); close(done[1]);
            SRARoute check = {0}, reply = {0};
            const char *mutationStage = "initial-read";
            bool mutationAttempted = false;
            int mutation = verifyBaselines(address, &original, loopDestination, &loopSnapshot, readRoute, &mutationStage);
            int mutationError = mutation ? errno : 0;
            if (!mutation && apply) {
                mutationStage = "change-exchange";
                mutationAttempted = true;
                mutation = exchangeRoute(&change, &reply); mutationError = mutation ? errno : 0;
            }
            int readyState = 0;
            if (!mutation) {
                mutationStage = guardianCheck ? "readonly-readback" : "change-readback";
                mutation = readRoute(address, &check); mutationError = mutation ? errno : 0;
                if (!mutation && (guardianCheck ? !sameRoute(&check, &original) : (check.aligned.rtm_index != loopLink.sdl_index || !matchesRecoveryPlan(&check, &recoveryPlan)))) {
                    mutation = -1; mutationError = EIO;
                }
                readyState = mutation == 0;
            }
            printf("guardian stage=%s result=%d errno=%d ready=%d\n", mutationStage, mutation, mutationError, readyState); fflush(stdout);
            (void)write(ready[1], &readyState, sizeof(readyState)); close(ready[1]);
            int waitResult = 0, waitError = 0;
            int64_t waitStart = nowMS();
            if (readyState) {
                waitResult = waitFD(done[0], POLLIN | POLLHUP, waitStart + 12000);
                waitError = waitResult ? errno : 0;
                printf("guardian waitResult=%d waitErrno=%d elapsedMS=%lld\n", waitResult, waitError, (long long)(nowMS() - waitStart)); fflush(stdout);
                if (guardianTimeout && !(waitResult && waitError == ETIMEDOUT)) { mutation = -1; mutationError = EPROTO; }
            }
            int restored;
            if (guardianCheck || !mutationAttempted) {
                restored = readRoute(address, &check);
                if (!restored && !sameRoute(&check, &original)) { restored = -1; errno = ESTALE; }
            } else restored = restoreRoute(address, &original, &recoveryPlan);
            printf("guardian readonly=%d mutation=%d restored=%d errno=%d\n", guardianCheck, mutation, restored == 0, restored ? errno : 0); fflush(stdout);
            close(done[0]); _exit(restored ? 2 : mutation ? 1 : 0);
        }
        close(ready[1]); close(done[0]);
        int readyState = 0;
        if (!waitFD(ready[0], POLLIN, nowMS() + 6000) && read(ready[0], &readyState, sizeof(readyState)) == sizeof(readyState) && readyState) {
            if (guardianCheck) { puts("guardian-readonly parent-ready=1 routeWrites=0"); fflush(stdout); }
            else {
                probeSelf(@"temporary-cellular-self", host, NO);
                probe(@"temporary-cellular-QueryType", host, NULL, NO);
            }
        } else fputs("Temporary route not verified; test skipped.\n", stderr);
        close(ready[0]);
        if (!guardianTimeout) close(done[1]);
        int status = 0; if (reapGuardian(guardian, &status)) return 2;
        if (guardianTimeout) close(done[1]);
        SRARoute final = {0}; bool restored = !readRoute(address, &final) && sameRoute(&final, &original);
        // waitpid above establishes that the guardian can no longer write.
        // A fresh guarded GET inside restoreRoute is still required; no concurrent rescue.
        if (apply && !restored) {
            int fallback = restoreRoute(address, &original, &recoveryPlan);
            int fallbackError = fallback ? errno : 0;
            restored = !readRoute(address, &final) && sameRoute(&final, &original);
            printf("parent fallbackResult=%d fallbackErrno=%d restoreVerified=%d guardianReaped=1\n", fallback, fallbackError, restored); fflush(stdout);
        }
        printf("parent restoreVerified=%d guardianExit=%d\n", restored, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return restored && WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : 2;
    }
}
