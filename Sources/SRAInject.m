#import "SRAInject.h"
#import "SRACommon.h"
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <fcntl.h>
#import <poll.h>
#import <unistd.h>
#import <errno.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <string.h>
#import <time.h>

extern intptr_t _dyld_get_image_slide(const struct mach_header *header);

static int (*SRARealConnect)(int, const struct sockaddr *, socklen_t);
static BOOL (*SRAOriginalBoolForKey)(id, SEL, NSString *);
static NSString *(*SRAOriginalStringForKey)(id, SEL, NSString *);
static id (*SRAOriginalObjectForKey)(id, SEL, NSString *);
static int SRAPreferredTunnel = -1;
static int SRALoggedTunnel = -1;
static char SRACachedHost[INET_ADDRSTRLEN];
static time_t SRACachedHostAt;

// Active only inside a SideStore host: the standalone app or LiveContainer's
// SideStore guest (LiveContainer swaps NSBundle.mainBundle to the guest).
static BOOL SRAIsSideStoreHost(void) {
    NSBundle *bundle = NSBundle.mainBundle;
    NSString *identifier = bundle.bundleIdentifier;
    if ([identifier isEqualToString:@"com.SideStore.SideStore"] ||
        [identifier hasPrefix:@"com.SideStore.SideStore."]) return YES;
    return [[bundle objectForInfoDictionaryKey:@"CFBundleExecutable"] isEqualToString:@"SideStore"];
}

static int SRAInterfaceRank(const char *name) {
    if (strcmp(name, "en0") == 0) return 0;          // Wi-Fi
    if (strncmp(name, "bridge", 6) == 0) return 1;   // Personal Hotspot bridge
    if (strncmp(name, "pdp_ip", 6) == 0) return 2;   // cellular (point-to-point)
    return INT_MAX;
}

// Wi-Fi first, then hotspot bridge, then cellular; never loopback, tunnel or
// link-local addresses.
static NSString *SRAInterfaceHost(BOOL includeCellular) {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0) return nil;
    NSString *host = nil;
    int bestRank = INT_MAX;
    for (struct ifaddrs *item = interfaces; item; item = item->ifa_next) {
        if (!item->ifa_addr || !item->ifa_name || item->ifa_addr->sa_family != AF_INET) continue;
        if (!(item->ifa_flags & IFF_UP) || (item->ifa_flags & IFF_LOOPBACK)) continue;
        int rank = SRAInterfaceRank(item->ifa_name);
        if (rank == INT_MAX || (rank == 2 && !includeCellular)) continue;
        if (rank >= bestRank) continue;
        struct sockaddr_in *address = (struct sockaddr_in *)item->ifa_addr;
        uint32_t value = ntohl(address->sin_addr.s_addr);
        unsigned first = value >> 24;
        if (!value || first == 0 || first == 127 || first >= 224 || (value >> 16) == 0xa9fe) continue;
        char buffer[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &address->sin_addr, buffer, sizeof(buffer))) {
            host = [NSString stringWithUTF8String:buffer];
            bestRank = rank;
        }
    }
    freeifaddrs(interfaces);
    return host;
}

static NSString *SRADeviceHost(void) {
    time_t now = time(NULL);
    if (SRACachedHost[0] && now - SRACachedHostAt < 3) return @(SRACachedHost);
    NSString *host = SRAInterfaceHost(YES) ?: @"127.0.0.1";
    strlcpy(SRACachedHost, host.UTF8String, sizeof(SRACachedHost));
    SRACachedHostAt = now;
    return @(SRACachedHost);
}

static BOOL SRAIsLocalIPv4(in_addr_t address) {
    if (address == htonl(INADDR_LOOPBACK) || address == htonl(INADDR_ANY)) return YES;
    struct ifaddrs *interfaces = NULL;
    BOOL found = NO;
    if (getifaddrs(&interfaces) == 0) {
        for (struct ifaddrs *item = interfaces; item; item = item->ifa_next) {
            if (item->ifa_addr && item->ifa_addr->sa_family == AF_INET &&
                ((struct sockaddr_in *)item->ifa_addr)->sin_addr.s_addr == address) { found = YES; break; }
        }
        freeifaddrs(interfaces);
    }
    return found;
}

// The sandbox refuses connects to lockdownd (port 62078) on local addresses.
// A dual-stack IPv6 socket aimed at an IPv4-mapped destination with
// IPV6_BOUND_IF = lo0 gets past that rule; source binding to a real local
// interface address satisfies lockdownd's peer check on newer iOS.
typedef struct {
    const char *destination; // "loopback", "host" or "any"
    const char *source;      // "none", "host" or "loopback"
    BOOL boundLo0;
} SRATunnelCandidate;

static const SRATunnelCandidate SRATunnelCandidates[] = {
    // ldprobe's verified combinations on iOS 26.4+/27: destination is the
    // local interface address (or 0.0.0.0), never 127.0.0.1, which lockdownd
    // rejects for non-kernel peers.
    { "host", "none", YES },
    { "any", "host", YES },
    { "host", "host", YES },
    { "host", "none", NO },
    { "any", "host", NO },
    { "loopback", "host", YES },
    { "loopback", "none", YES },
    { "loopback", "loopback", YES },
};

static int SRATunnelConnect(NSString *destination, NSString *source, BOOL boundLo0) {
    int sock = socket(AF_INET6, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    int enabled = 1;
    setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
    int v6only = 0;
    setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    if (boundLo0) {
        uint32_t index = if_nametoindex("lo0");
        if (index == 0) { close(sock); errno = ENODEV; return -1; }
        setsockopt(sock, IPPROTO_IPV6, IPV6_BOUND_IF, &index, sizeof(index));
    }
    if (source) {
        struct sockaddr_in6 local = {0};
        local.sin6_len = sizeof(local);
        local.sin6_family = AF_INET6;
        char mapped[64];
        snprintf(mapped, sizeof(mapped), "::ffff:%s", source.UTF8String);
        if (inet_pton(AF_INET6, mapped, &local.sin6_addr) != 1) { close(sock); errno = EINVAL; return -1; }
        if (bind(sock, (struct sockaddr *)&local, sizeof(local)) != 0) {
            int error = errno; close(sock); errno = error; return -1;
        }
    }
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        int error = errno; close(sock); errno = error; return -1;
    }
    struct sockaddr_in6 remote = {0};
    remote.sin6_len = sizeof(remote);
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(62078);
    char target[64];
    snprintf(target, sizeof(target), "::ffff:%s", destination.UTF8String);
    if (inet_pton(AF_INET6, target, &remote.sin6_addr) != 1) { close(sock); errno = EINVAL; return -1; }
    int result = connect(sock, (struct sockaddr *)&remote, sizeof(remote));
    if (result != 0) {
        if (errno != EINPROGRESS) { int error = errno; close(sock); errno = error; return -1; }
        struct pollfd item = { .fd = sock, .events = POLLOUT };
        int ready;
        do { ready = poll(&item, 1, 600); } while (ready < 0 && errno == EINTR);
        if (ready <= 0) { int error = ready == 0 ? ETIMEDOUT : errno; close(sock); errno = error; return -1; }
        int error = 0;
        socklen_t length = sizeof(error);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &length) != 0) {
            int saved = errno; close(sock); errno = saved; return -1;
        }
        if (error) { close(sock); errno = error; return -1; }
    }
    if (fcntl(sock, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        int error = errno; close(sock); errno = error; return -1;
    }
    return sock;
}

static BOOL SRATunnelSendAll(int sock, const void *bytes, size_t length) {
    const char *cursor = (const char *)bytes;
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = send(sock, cursor + offset, length - offset, 0);
        if (count > 0) { offset += (size_t)count; continue; }
        if (count < 0 && errno == EINTR) continue;
        return NO;
    }
    return YES;
}

// Confirm the candidate really reaches lockdownd: send an unauthenticated
// QueryType request and expect the com.apple.mobile.lockdown type back.
static BOOL SRATunnelValidate(NSString *destination, NSString *source, BOOL boundLo0) {
    static const char *request =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        "<plist version=\"1.0\"><dict><key>Request</key><string>QueryType</string></dict></plist>";
    int sock = SRATunnelConnect(destination, source, boundLo0);
    if (sock < 0) return NO;
    size_t bodyLength = strlen(request);
    uint32_t header = htonl((uint32_t)bodyLength);
    BOOL sent = SRATunnelSendAll(sock, &header, sizeof(header)) &&
                SRATunnelSendAll(sock, request, bodyLength);
    BOOL valid = NO;
    if (sent) {
        struct pollfd item = { .fd = sock, .events = POLLIN };
        int ready;
        do { ready = poll(&item, 1, 700); } while (ready < 0 && errno == EINTR);
        if (ready > 0) {
            char buffer[1024];
            ssize_t count = recv(sock, buffer, sizeof(buffer) - 1, 0);
            if (count > 0) {
                buffer[count] = 0;
                valid = strstr(buffer, "com.apple.mobile.lockdown") != NULL;
            }
        }
    }
    close(sock);
    return valid;
}

static int SRATunnelOpen(void) {
    NSString *host = SRAInterfaceHost(NO);
    int count = (int)(sizeof(SRATunnelCandidates) / sizeof(SRATunnelCandidates[0]));
    int order[16];
    int total = 0;
    if (SRAPreferredTunnel >= 0 && SRAPreferredTunnel < count) order[total++] = SRAPreferredTunnel;
    for (int i = 0; i < count && total < 16; i++) {
        if (i != SRAPreferredTunnel) order[total++] = i;
    }
    int lastError = EPERM;
    for (int k = 0; k < total; k++) {
        const SRATunnelCandidate *candidate = &SRATunnelCandidates[order[k]];
        BOOL needsHost = strcmp(candidate->destination, "host") == 0 || strcmp(candidate->source, "host") == 0;
        if (needsHost && !host) continue;
        NSString *destination = strcmp(candidate->destination, "loopback") == 0 ? @"127.0.0.1"
            : (strcmp(candidate->destination, "host") == 0 ? host : @"0.0.0.0");
        NSString *source = strcmp(candidate->source, "none") == 0 ? nil
            : (strcmp(candidate->source, "host") == 0 ? host : @"127.0.0.1");
        if (order[k] == SRAPreferredTunnel) {
            int sock = SRATunnelConnect(destination, source, candidate->boundLo0);
            if (sock >= 0) return sock;
            lastError = errno;
            SRAPreferredTunnel = -1;
            continue;
        }
        if (!SRATunnelValidate(destination, source, candidate->boundLo0)) {
            lastError = ECONNREFUSED;
            continue;
        }
        int sock = SRATunnelConnect(destination, source, candidate->boundLo0);
        if (sock < 0) { lastError = errno; continue; }
        SRAPreferredTunnel = order[k];
        if (SRALoggedTunnel != order[k]) {
            SRALoggedTunnel = order[k];
            os_log(SRALog(), "local lockdownd transport strategy=%d dest=%{public}s source=%{public}s lo0=%d build=%{public}s",
                   order[k], destination.UTF8String, source ? source.UTF8String : "none",
                   candidate->boundLo0, APELIN_BUILD_ID);
        }
        return sock;
    }
    errno = lastError;
    return -1;
}

// Replace the caller's socket descriptor with a connected tunnel socket so the
// rest of the process keeps using the same fd number.
static int SRAInjectConnect(int fd, const struct sockaddr *address, socklen_t length) {
    if (!SRARealConnect) SRARealConnect = dlsym(RTLD_DEFAULT, "connect");
    if (SRARealConnect && address && length >= (socklen_t)sizeof(struct sockaddr_in) &&
        address->sa_family == AF_INET && SRAIsSideStoreHost()) {
        const struct sockaddr_in *target = (const struct sockaddr_in *)address;
        if (ntohs(target->sin_port) == 62078 && SRAIsLocalIPv4(target->sin_addr.s_addr)) {
            int tunnel = SRATunnelOpen();
            if (tunnel < 0) {
                int error = errno ?: EPERM;
                os_log_error(SRALog(), "local lockdownd transport failed errno=%d build=%{public}s",
                             error, APELIN_BUILD_ID);
                errno = error;
                return -1;
            }
            int flags = fcntl(fd, F_GETFL, 0);
            if (flags >= 0) fcntl(tunnel, F_SETFL, flags);
            if (dup2(tunnel, fd) < 0) {
                int error = errno; close(tunnel); errno = error; return -1;
            }
            close(tunnel);
            return 0;
        }
    }
    return SRARealConnect(fd, address, length);
}

static void SRAPatchImageConnect(const struct mach_header *header, intptr_t slide) {
    if (!header || !SRARealConnect || header->magic != MH_MAGIC_64) return;
    const struct mach_header_64 *mach = (const struct mach_header_64 *)header;
    const struct load_command *command = (const struct load_command *)((const char *)mach + sizeof(*mach));
    unsigned patched = 0;
    for (uint32_t i = 0; i < mach->ncmds; i++) {
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
            const struct section_64 *section = (const struct section_64 *)((const char *)segment + sizeof(*segment));
            for (uint32_t s = 0; s < segment->nsects; s++, section++) {
                uint32_t type = section->flags & SECTION_TYPE;
                if (type != S_NON_LAZY_SYMBOL_POINTERS && type != S_LAZY_SYMBOL_POINTERS &&
                    type != S_LAZY_DYLIB_SYMBOL_POINTERS) continue;
                if (!section->size || section->size % sizeof(uintptr_t) != 0) continue;
                uintptr_t start = slide + (uintptr_t)section->addr;
                uintptr_t *slots = (uintptr_t *)start;
                size_t count = section->size / sizeof(uintptr_t);
                for (size_t k = 0; k < count; k++) {
                    if (slots[k] != (uintptr_t)SRARealConnect) continue;
                    uintptr_t page = (start + k * sizeof(uintptr_t)) & ~(uintptr_t)4095;
                    kern_return_t result = vm_protect(mach_task_self(), (vm_address_t)page, 4096, FALSE,
                                                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                    if (result != KERN_SUCCESS) {
                        os_log_error(SRALog(), "vm_protect failed kr=%d build=%{public}s", result, APELIN_BUILD_ID);
                        continue;
                    }
                    slots[k] = (uintptr_t)&SRAInjectConnect;
                    patched++;
                }
            }
        }
        command = (const struct load_command *)((const char *)command + command->cmdsize);
    }
    if (patched) os_log(SRALog(), "connect symbol slots patched=%u build=%{public}s", patched, APELIN_BUILD_ID);
}

static void SRAImageAdded(const struct mach_header *header, intptr_t slide) {
    SRAPatchImageConnect(header, slide);
}

static BOOL SRAInjectBoolForKey(id self, SEL selector, NSString *key) {
    if ([key isEqualToString:@"useLocalVPN"] && SRAIsSideStoreHost()) return NO;
    return SRAOriginalBoolForKey(self, selector, key);
}

static NSString *SRAInjectStringForKey(id self, SEL selector, NSString *key) {
    if ([key isEqualToString:@"RemoteServerIp"] && SRAIsSideStoreHost()) return SRADeviceHost();
    return SRAOriginalStringForKey(self, selector, key);
}

static id SRAInjectObjectForKey(id self, SEL selector, NSString *key) {
    if (SRAIsSideStoreHost()) {
        if ([key isEqualToString:@"useLocalVPN"]) return @NO;
        if ([key isEqualToString:@"RemoteServerIp"]) return SRADeviceHost();
    }
    return SRAOriginalObjectForKey(self, selector, key);
}

void SRAInstallLocalAccess(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        SRARealConnect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_DEFAULT, "connect");
        if (!SRARealConnect) {
            os_log_error(SRALog(), "connect symbol unavailable; local transport disabled");
            return;
        }
        Method boolMethod = class_getInstanceMethod(NSUserDefaults.class, @selector(boolForKey:));
        Method stringMethod = class_getInstanceMethod(NSUserDefaults.class, @selector(stringForKey:));
        Method objectMethod = class_getInstanceMethod(NSUserDefaults.class, @selector(objectForKey:));
        if (boolMethod && stringMethod && objectMethod) {
            SRAOriginalBoolForKey = (BOOL (*)(id, SEL, NSString *))method_getImplementation(boolMethod);
            SRAOriginalStringForKey = (NSString *(*)(id, SEL, NSString *))method_getImplementation(stringMethod);
            SRAOriginalObjectForKey = (id (*)(id, SEL, NSString *))method_getImplementation(objectMethod);
            method_setImplementation(boolMethod, (IMP)SRAInjectBoolForKey);
            method_setImplementation(stringMethod, (IMP)SRAInjectStringForKey);
            method_setImplementation(objectMethod, (IMP)SRAInjectObjectForKey);
        }
        // LiveContainer's LiveProcess loads the guest later, so keep patching
        // every image that appears; the transport is gated on the host bundle.
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const struct mach_header *header = _dyld_get_image_header(i);
            SRAPatchImageConnect(header, _dyld_get_image_slide(header));
        }
        _dyld_register_func_for_add_image(SRAImageAdded);
        os_log(SRALog(), "Local access installed build=%{public}s", APELIN_BUILD_ID);
    });
}

__attribute__((constructor)) static void SRAInjectInit(void) {
    NSString *identifier = NSBundle.mainBundle.bundleIdentifier;
    if ([identifier isEqualToString:@"com.apple.springboard"]) return;
    os_log(SRALog(), "SRAInject loaded bundle=%{public}s build=%{public}s",
           identifier.UTF8String ?: "nil", APELIN_BUILD_ID);
    SRAInstallLocalAccess();
}
