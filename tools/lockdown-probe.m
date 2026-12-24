#import <Foundation/Foundation.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include "probe-proc-info.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#if __has_include(<net/route.h>)
#include <net/route.h>
#else
// Darwin XNU 8792 route message ABI; iPhoneOS SDKs may omit net/route.h.
struct rt_metrics { uint32_t values[14]; };
struct rt_msghdr {
    uint16_t rtm_msglen; uint8_t rtm_version, rtm_type; uint16_t rtm_index;
    int rtm_flags, rtm_addrs; pid_t rtm_pid;
    int rtm_seq, rtm_errno, rtm_use; uint32_t rtm_inits;
    struct rt_metrics rtm_rmx;
};
#define RTM_VERSION 5
#define RTM_GET 4
#define RTA_DST 1
#define RTF_GATEWAY 0x2
#define RTF_HOST 0x4
#define RTF_REJECT 0x8
#define RTF_BLACKHOLE 0x1000
_Static_assert(sizeof(struct rt_msghdr) == 92, "Darwin route message ABI");
#endif
#ifndef RTA_DST
#define RTA_DST 1
#endif
#ifndef RTA_GATEWAY
#define RTA_GATEWAY 2
#endif
#ifndef RTA_IFP
#define RTA_IFP 16
#endif
#ifndef RTA_IFA
#define RTA_IFA 32
#endif
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <stdio.h>
#include <stdint.h>

static int64_t nowMS(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int waitFD(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t remaining = deadline - nowMS();
        if (remaining <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = { .fd = fd, .events = events };
        int r = poll(&p, 1, (int)remaining);
        if (r > 0) return 0;
        if (r == 0) { errno = ETIMEDOUT; return -1; }
        if (errno != EINTR) return -1;
    }
}
static int exactIO(int fd, void *buffer, size_t count, BOOL writing) {
    size_t offset = 0; int64_t deadline = nowMS() + 2000;
    while (offset < count) {
        if (waitFD(fd, writing ? POLLOUT : POLLIN, deadline)) return -1;
        ssize_t n = writing ? send(fd, (char *)buffer + offset, count - offset, 0)
                            : recv(fd, (char *)buffer + offset, count - offset, 0);
        if (n > 0) { offset += (size_t)n; continue; }
        if (n == 0) { errno = ECONNRESET; return -1; }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
    }
    return 0;
}
static NSString *endpoint(int fd, BOOL peer) {
    struct sockaddr_storage a = {0}; socklen_t n = sizeof(a);
    int r = peer ? getpeername(fd, (struct sockaddr *)&a, &n) : getsockname(fd, (struct sockaddr *)&a, &n);
    if (r) return @"unavailable";
    if (a.ss_family == AF_UNIX) return @"unix";
    if (a.ss_family == AF_INET6) {
        struct sockaddr_in6 *v = (void *)&a; char text[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &v->sin6_addr, text, sizeof(text))) return @"unavailable";
        return [NSString stringWithFormat:@"[%s%%%u]:%u", text, v->sin6_scope_id, ntohs(v->sin6_port)];
    }
    if (a.ss_family != AF_INET) return @"other";
    struct sockaddr_in *v = (void *)&a; char text[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &v->sin_addr, text, sizeof(text))) return @"unavailable";
    return [NSString stringWithFormat:@"%s:%u", text, ntohs(v->sin_port)];
}
static void probeAddressOnInterface(NSString *label, const char *destination, const char *source, BOOL unixSocket, BOOL loopbackInterface, int family, unsigned int scope, const char *interfaceName) {
    NSMutableDictionary *result = [@{@"case":label, @"uid":@(getuid())} mutableCopy];
    int fd = -1; NSString *stage = @"socket"; int error = 0;
    do {
        fd = socket(unixSocket ? AF_UNIX : family, SOCK_STREAM, 0);
        if (fd < 0) break;
        int one = 1;
        stage = @"socket-options";
        if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) break;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) break;
        if (loopbackInterface || interfaceName) {
            stage = @"bound-interface";
            const char *name = interfaceName ?: "lo0";
            result[@"requestedInterface"] = [NSString stringWithUTF8String:name];
            unsigned int index = if_nametoindex(name);
            if (!index) { errno = ENXIO; break; }
            int level = family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP;
            int option = family == AF_INET6 ? IPV6_BOUND_IF : IP_BOUND_IF;
            if (setsockopt(fd, level, option, &index, sizeof(index))) break;
            unsigned int actualIndex = 0; socklen_t indexLength = sizeof(actualIndex);
            if (getsockopt(fd, level, option, &actualIndex, &indexLength)) break;
            result[@"boundIndex"] = @(actualIndex);
            if (indexLength != sizeof(actualIndex) || actualIndex != index) { errno = EPROTO; break; }
        }
        if (source) {
            stage = @"bind";
            if (family == AF_INET6) {
                struct sockaddr_in6 local = { .sin6_len = sizeof(local), .sin6_family = AF_INET6 };
                if (inet_pton(AF_INET6, source, &local.sin6_addr) != 1) { errno = EINVAL; break; }
                if (IN6_IS_ADDR_LINKLOCAL(&local.sin6_addr)) local.sin6_scope_id = scope;
                if (bind(fd, (struct sockaddr *)&local, sizeof(local))) break;
            } else {
                struct sockaddr_in local = { .sin_len = sizeof(local), .sin_family = AF_INET };
                if (inet_pton(AF_INET, source, &local.sin_addr) != 1) { errno = EINVAL; break; }
                if (bind(fd, (struct sockaddr *)&local, sizeof(local))) break;
            }
        }
        struct sockaddr_storage target = {0}; socklen_t length;
        if (unixSocket) {
            struct sockaddr_un *u = (void *)&target; u->sun_family = AF_UNIX;
            if (strlcpy(u->sun_path, destination, sizeof(u->sun_path)) >= sizeof(u->sun_path)) { errno = ENAMETOOLONG; break; }
            u->sun_len = (uint8_t)(offsetof(struct sockaddr_un, sun_path) + strlen(u->sun_path) + 1);
            length = u->sun_len;
        } else if (family == AF_INET6) {
            struct sockaddr_in6 *v = (void *)&target;
            v->sin6_len = sizeof(*v); v->sin6_family = AF_INET6; v->sin6_port = htons(62078);
            if (inet_pton(AF_INET6, destination, &v->sin6_addr) != 1) { errno = EINVAL; break; }
            if (IN6_IS_ADDR_LINKLOCAL(&v->sin6_addr)) v->sin6_scope_id = scope;
            length = sizeof(*v);
        } else {
            struct sockaddr_in *v = (void *)&target;
            v->sin_len = sizeof(*v); v->sin_family = AF_INET; v->sin_port = htons(62078);
            if (inet_pton(AF_INET, destination, &v->sin_addr) != 1) { errno = EINVAL; break; }
            length = sizeof(*v);
        }
        stage = @"connect";
        int r = connect(fd, (struct sockaddr *)&target, length);
        if (r && errno == EINPROGRESS) {
            if (waitFD(fd, POLLOUT, nowMS() + 1500)) break;
            int e = 0; socklen_t size = sizeof(e);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &size)) break;
            if (e) { errno = e; break; }
        } else if (r) break;
        result[@"local"] = endpoint(fd, NO); result[@"peer"] = endpoint(fd, YES);
        NSData *request = [NSPropertyListSerialization dataWithPropertyList:@{@"Request":@"QueryType", @"Label":@"SRA transport probe"} format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
        uint32_t size = htonl((uint32_t)request.length);
        stage = @"send-header"; if (exactIO(fd, &size, sizeof(size), YES)) break;
        stage = @"send-query"; if (exactIO(fd, (void *)request.bytes, request.length, YES)) break;
        stage = @"read-header"; if (exactIO(fd, &size, sizeof(size), NO)) break;
        size = ntohl(size); result[@"responseBytes"] = @(size);
        if (!size || size > 65536) { errno = EMSGSIZE; break; }
        NSMutableData *reply = [NSMutableData dataWithLength:size];
        stage = @"read-reply"; if (exactIO(fd, reply.mutableBytes, size, NO)) break;
        stage = @"parse-reply";
        id plist = [NSPropertyListSerialization propertyListWithData:reply options:NSPropertyListImmutable format:NULL error:NULL];
        if (![plist isKindOfClass:[NSDictionary class]]) { errno = EPROTO; break; }
        for (NSString *key in @[@"Type", @"Error", @"Request"]) {
            id value = plist[key]; if ([value isKindOfClass:[NSString class]]) result[key] = value;
        }
        result[@"queryTypeOK"] = @([plist[@"Type"] isEqual:@"com.apple.mobile.lockdown"]);
        stage = @"complete";
    } while (0);
    if (![stage isEqual:@"complete"]) error = errno;
    result[@"stage"] = stage; result[@"errno"] = @(error);
    if (fd >= 0) close(fd);
    NSData *json = [NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String); fflush(stdout);
}
static void probeAddress(NSString *label, const char *destination, const char *source, BOOL unixSocket, BOOL loopbackInterface, int family, unsigned int scope) {
    probeAddressOnInterface(label, destination, source, unixSocket, loopbackInterface, family, scope, NULL);
}
static void probeScoped(NSString *label, const char *destination, const char *source, BOOL unixSocket, BOOL loopbackInterface) {
    probeAddress(label, destination, source, unixSocket, loopbackInterface, AF_INET, 0);
}
static void probe(NSString *label, const char *destination, const char *source, BOOL unixSocket) {
    probeScoped(label, destination, source, unixSocket, NO);
}
static void probeBoundTarget(NSString *label, const char *address, const char *interfaceName, unsigned int scopeMask, const char *destination) {
    NSMutableDictionary *out = [@{@"case":label, @"uid":@(getuid())} mutableCopy];
    int listener = -1, client = -1, accepted = -1; NSString *stage = @"listen-socket"; int error = 0;
    do {
        listener = socket(AF_INET, SOCK_STREAM, 0); if (listener < 0) break;
        int one = 1;
        if (setsockopt(listener, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) break;
        unsigned int index = if_nametoindex(interfaceName);
        if (!index) { errno = ENXIO; break; }
        struct sockaddr_in local = { .sin_len = sizeof(local), .sin_family = AF_INET };
        if (scopeMask & 1u) {
            stage = @"listener-bound-interface";
            if (setsockopt(listener, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index))) break;
        }
        if (inet_pton(AF_INET, address, &local.sin_addr) != 1) { errno = EINVAL; break; }
        out[@"listenerAddress"] = [NSString stringWithUTF8String:address];
        out[@"destination"] = [NSString stringWithUTF8String:(destination ?: address)];
        out[@"interface"] = [NSString stringWithUTF8String:interfaceName];
        out[@"scopeMask"] = @(scopeMask);
        if (scopeMask & 4u) local.sin_addr.s_addr = htonl(INADDR_ANY);
        out[@"wildcardListener"] = @((scopeMask & 4u) != 0);
        stage = @"listener-bind";
        if (fcntl(listener, F_SETFL, O_NONBLOCK)) break;
        if (bind(listener, (struct sockaddr *)&local, sizeof(local)) || listen(listener, 1)) break;
        socklen_t length = sizeof(local);
        if (getsockname(listener, (struct sockaddr *)&local, &length)) break;
        out[@"port"] = @(ntohs(local.sin_port));
        if (inet_pton(AF_INET, destination ?: address, &local.sin_addr) != 1) { errno = EINVAL; break; }
        client = socket(AF_INET, SOCK_STREAM, 0); if (client < 0) break;
        if (setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) break;
        if (scopeMask & 2u) {
            stage = @"client-bound-interface";
            if (setsockopt(client, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index))) break;
        }
        if (fcntl(client, F_SETFL, O_NONBLOCK)) break;
        stage = @"connect";
        int r = connect(client, (struct sockaddr *)&local, sizeof(local));
        if (r && errno == EINPROGRESS) {
            if (waitFD(client, POLLOUT, nowMS() + 1500)) break;
            int e = 0; socklen_t n = sizeof(e);
            if (getsockopt(client, SOL_SOCKET, SO_ERROR, &e, &n)) break;
            if (e) { errno = e; break; }
        } else if (r) break;
        stage = @"accept";
        if (waitFD(listener, POLLIN, nowMS() + 1500)) break;
        accepted = accept(listener, NULL, NULL); if (accepted < 0) break;
        if (setsockopt(accepted, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) || fcntl(accepted, F_SETFL, O_NONBLOCK)) break;
        out[@"local"] = endpoint(client, NO); out[@"acceptedPeer"] = endpoint(accepted, YES);
        uint8_t sent = 0x53, received = 0; stage = @"client-to-server";
        if (exactIO(client, &sent, 1, YES) || exactIO(accepted, &received, 1, NO)) break;
        if (received != sent) { errno = EPROTO; break; }
        sent = 0x41; received = 0; stage = @"server-to-client";
        if (exactIO(accepted, &sent, 1, YES) || exactIO(client, &received, 1, NO)) break;
        if (received != sent) { errno = EPROTO; break; }
        out[@"bidirectionalOK"] = @YES; stage = @"complete";
    } while (0);
    if (![stage isEqual:@"complete"]) error = errno;
    out[@"stage"] = stage; out[@"errno"] = @(error);
    if (accepted >= 0) close(accepted); if (client >= 0) close(client); if (listener >= 0) close(listener);
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String); fflush(stdout);
}
static void probeBoundSelf(NSString *label, const char *address, const char *interfaceName, unsigned int scopeMask) {
    probeBoundTarget(label, address, interfaceName, scopeMask, NULL);
}
static void probeLockdownBind(const char *address, const char *interfaceName) {
    NSMutableDictionary *out = [@{@"case":@"lockdown-port-bind-probe", @"uid":@(getuid()), @"address":[NSString stringWithUTF8String:address], @"port":@62078} mutableCopy];
    int fd = -1, error = 0; NSString *stage = @"socket";
    do {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) break;
        if (interfaceName) {
            stage = @"bound-interface";
            unsigned int index = if_nametoindex(interfaceName);
            if (!index) { errno = ENXIO; break; }
            if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index))) break;
            out[@"interface"] = @(interfaceName);
            out[@"interfaceIndex"] = @(index);
        }
        struct sockaddr_in local = { .sin_len = sizeof(local), .sin_family = AF_INET, .sin_port = htons(62078) };
        if (inet_pton(AF_INET, address, &local.sin_addr) != 1) { errno = EINVAL; stage = @"address"; break; }
        stage = @"bind";
        if (bind(fd, (struct sockaddr *)&local, sizeof(local))) break;
        out[@"bindAvailable"] = @YES;
        stage = @"complete";
    } while (0);
    if (![stage isEqual:@"complete"]) error = errno;
    out[@"stage"] = stage; out[@"errno"] = @(error);
    if (fd >= 0) close(fd);
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String); fflush(stdout);
}
static void probeSelf(NSString *label, const char *host, BOOL bindSource) {
    NSMutableDictionary *out = [@{@"case":label, @"uid":@(getuid())} mutableCopy];
    int listener = -1, client = -1, accepted = -1;
    NSString *stage = @"listen-socket"; int error = 0;
    do {
        listener = socket(AF_INET, SOCK_STREAM, 0); if (listener < 0) break;
        struct sockaddr_in local = { .sin_len = sizeof(local), .sin_family = AF_INET };
        // A wildcard listener matches lockdownd's listener topology; random port.
        stage = @"listen-bind";
        if (bind(listener, (struct sockaddr *)&local, sizeof(local))) break;
        if (listen(listener, 1)) break;
        socklen_t length = sizeof(local);
        if (getsockname(listener, (struct sockaddr *)&local, &length)) break;
        out[@"port"] = @(ntohs(local.sin_port));
        client = socket(AF_INET, SOCK_STREAM, 0); if (client < 0) break;
        int one = 1;
        if (setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) break;
        if (fcntl(client, F_SETFL, O_NONBLOCK)) break;
        struct sockaddr_in source = { .sin_len = sizeof(source), .sin_family = AF_INET };
        if (inet_pton(AF_INET, host, &source.sin_addr) != 1) { errno = EINVAL; break; }
        if (bindSource) {
            stage = @"source-bind";
            if (bind(client, (struct sockaddr *)&source, sizeof(source))) break;
            local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        } else local.sin_addr = source.sin_addr;
        stage = @"connect";
        int r = connect(client, (struct sockaddr *)&local, sizeof(local));
        if (r && errno == EINPROGRESS) {
            if (waitFD(client, POLLOUT, nowMS() + 1500)) break;
            int e = 0; socklen_t n = sizeof(e);
            if (getsockopt(client, SOL_SOCKET, SO_ERROR, &e, &n)) break;
            if (e) { errno = e; break; }
        } else if (r) break;
        stage = @"accept";
        if (waitFD(listener, POLLIN, nowMS() + 1500)) break;
        accepted = accept(listener, NULL, NULL); if (accepted < 0) break;
        if (setsockopt(accepted, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) break;
        if (fcntl(accepted, F_SETFL, O_NONBLOCK)) break;
        out[@"local"] = endpoint(client, NO); out[@"acceptedPeer"] = endpoint(accepted, YES);
        uint8_t sent = 0x53, received = 0;
        stage = @"client-to-server";
        if (exactIO(client, &sent, 1, YES) || exactIO(accepted, &received, 1, NO)) break;
        if (received != sent) { errno = EPROTO; break; }
        stage = @"server-to-client"; sent = 0x41; received = 0;
        if (exactIO(accepted, &sent, 1, YES) || exactIO(client, &received, 1, NO)) break;
        if (received != sent) { errno = EPROTO; break; }
        out[@"bidirectionalOK"] = @YES; stage = @"complete";
    } while (0);
    if (![stage isEqual:@"complete"]) error = errno;
    out[@"stage"] = stage; out[@"errno"] = @(error);
    if (accepted >= 0) close(accepted);
    if (client >= 0) close(client);
    if (listener >= 0) close(listener);
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String); fflush(stdout);
}
static const struct sockaddr *SRAProbeRouteAddress(const unsigned char *bytes, size_t messageLength, int addrs, unsigned wanted) {
    size_t offset = sizeof(struct rt_msghdr);
    for (unsigned bit = 1; bit && bit <= RTA_IFA; bit <<= 1) {
        if (!(addrs & (int)bit)) continue;
        if (offset + 2 > messageLength) return NULL;
        const struct sockaddr *address = (const struct sockaddr *)(bytes + offset);
        if (address->sa_len == 1 || (!address->sa_len && bit != 4u && bit != 8u)) return NULL;
        size_t size = address->sa_len ? (address->sa_len + 3u) & ~3u : 4u;
        if (offset + size > messageLength) return NULL;
        if (bit == wanted) return address;
        offset += size;
    }
    return NULL;
}

static NSString *SRAProbeIPv4String(const struct sockaddr *address) {
    if (!address || address->sa_family != AF_INET || address->sa_len < sizeof(struct sockaddr_in)) return nil;
    char text[INET_ADDRSTRLEN] = {0};
    const struct sockaddr_in *value = (const struct sockaddr_in *)address;
    return inet_ntop(AF_INET, &value->sin_addr, text, sizeof(text)) ? [NSString stringWithUTF8String:text] : nil;
}

static int probeRouteScoped(NSString *label, const char *host, const char *scope) {
    NSString *query = host ? [NSString stringWithUTF8String:host] : @"";
    NSMutableDictionary *out = [@{@"case":label, @"operation":@"RTM_GET", @"uid":@(getuid()), @"query":(query ?: @"")} mutableCopy];
    int fd = -1; NSString *stage = @"route-socket"; int error = 0;
    do {
        unsigned int scopeIndex = 0;
        if (scope) {
            stage = @"scope-interface";
            out[@"requestedInterface"] = [NSString stringWithUTF8String:scope];
            scopeIndex = if_nametoindex(scope);
            if (!scopeIndex || scopeIndex > UINT16_MAX) { errno = ENXIO; break; }
            out[@"requestedIndex"] = @(scopeIndex);
        }
        stage = @"route-socket";
        fd = socket(PF_ROUTE, SOCK_RAW, AF_INET); if (fd < 0) break;
        int socketFlags = fcntl(fd, F_GETFL, 0);
        if (socketFlags < 0 || fcntl(fd, F_SETFL, socketFlags | O_NONBLOCK) < 0) break;
        struct { struct rt_msghdr header; struct sockaddr_in dst; } request = {0};
        if (scope) {
            request.header.rtm_flags = 0x1000000; // Darwin RTF_IFSCOPE; query only.
            request.header.rtm_index = (uint16_t)scopeIndex;
        }
        request.header.rtm_msglen = sizeof(request);
        request.header.rtm_version = RTM_VERSION; request.header.rtm_type = RTM_GET;
        request.header.rtm_addrs = RTA_DST; request.header.rtm_seq = 1; request.header.rtm_pid = getpid();
        request.dst.sin_len = sizeof(request.dst); request.dst.sin_family = AF_INET;
        if (inet_pton(AF_INET, host, &request.dst.sin_addr) != 1) { errno = EINVAL; break; }
        stage = @"route-query";
        ssize_t written = write(fd, &request, sizeof(request));
        if (written != (ssize_t)sizeof(request)) { if (written >= 0) errno = EIO; break; }
        int64_t deadline = nowMS() + 1500; BOOL found = NO;
        while (!found) {
            if (waitFD(fd, POLLIN, deadline)) break;
            union { struct rt_msghdr alignment; unsigned char bytes[8192]; } buffer;
            ssize_t count = read(fd, buffer.bytes, sizeof(buffer.bytes));
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (count < (ssize_t)sizeof(struct rt_msghdr)) { if (count >= 0) errno = EPROTO; break; }
            struct rt_msghdr *h = (struct rt_msghdr *)buffer.bytes;
            if (h->rtm_pid != getpid() || h->rtm_seq != 1) continue;
            if (h->rtm_version != RTM_VERSION || h->rtm_type != RTM_GET) { errno = EPROTO; break; }
            if (h->rtm_msglen > (uint16_t)count || h->rtm_msglen < sizeof(*h)) { errno = EPROTO; break; }
            if (h->rtm_errno) { errno = h->rtm_errno; break; }
            out[@"flags"] = @((unsigned int)h->rtm_flags); out[@"addrs"] = @((unsigned int)h->rtm_addrs);
            out[@"index"] = @(h->rtm_index); out[@"hostRoute"] = @((h->rtm_flags & RTF_HOST) != 0);
            out[@"gatewayRoute"] = @((h->rtm_flags & RTF_GATEWAY) != 0);
            out[@"reject"] = @((h->rtm_flags & RTF_REJECT) != 0);
            out[@"blackhole"] = @((h->rtm_flags & RTF_BLACKHOLE) != 0);
            char name[IF_NAMESIZE] = {0};
            if (if_indextoname(h->rtm_index, name)) out[@"interface"] = [NSString stringWithUTF8String:name];
            const struct sockaddr *destination = SRAProbeRouteAddress(buffer.bytes, h->rtm_msglen, h->rtm_addrs, RTA_DST);
            const struct sockaddr *gateway = SRAProbeRouteAddress(buffer.bytes, h->rtm_msglen, h->rtm_addrs, RTA_GATEWAY);
            const struct sockaddr *interfaceAddress = SRAProbeRouteAddress(buffer.bytes, h->rtm_msglen, h->rtm_addrs, RTA_IFA);
            NSString *destinationText = SRAProbeIPv4String(destination);
            NSString *gatewayText = SRAProbeIPv4String(gateway);
            NSString *interfaceAddressText = SRAProbeIPv4String(interfaceAddress);
            if (destinationText) out[@"destination"] = destinationText;
            if (gatewayText) out[@"gateway"] = gatewayText;
            if (interfaceAddressText) out[@"interfaceAddress"] = interfaceAddressText;
            const struct sockaddr *ifp = SRAProbeRouteAddress(buffer.bytes, h->rtm_msglen, h->rtm_addrs, RTA_IFP);
            if (ifp && ifp->sa_family == AF_LINK && ifp->sa_len >= 4) {
                const unsigned char *raw = (const unsigned char *)ifp;
                unsigned int ifpIndex = (unsigned int)raw[2] | ((unsigned int)raw[3] << 8);
                out[@"ifpIndex"] = @(ifpIndex);
                char ifpName[IF_NAMESIZE] = {0};
                if (if_indextoname(ifpIndex, ifpName)) out[@"ifpInterface"] = [NSString stringWithUTF8String:ifpName];
            }
            stage = @"complete"; found = YES;
        }
    } while (0);
    if (![stage isEqual:@"complete"]) error = errno;
    out[@"stage"] = stage; out[@"errno"] = @(error);
    if (fd >= 0) close(fd);
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String); fflush(stdout);
    return [stage isEqual:@"complete"] ? 0 : 1;
}
static void probeRoute(NSString *label, const char *host) {
    (void)probeRouteScoped(label, host, NULL);
}
// Read-only libproc queries: never duplicate or alter the inspected socket.
static int probeListener(pid_t pid) {
    NSMutableDictionary *out = [@{@"case":@"listener-snapshot", @"pid":@(pid), @"uid":@(getuid()),
        @"port":@62078, @"readOnly":@YES} mutableCopy];
    NSMutableArray *sockets = [NSMutableArray array];
    out[@"sockets"] = sockets;
    errno = 0;
    int needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    int error = needed > 0 ? 0 : errno;
    NSString *stage = @"list-fd-size";
    if (needed > 0 && needed < 1024 * 1024) {
        size_t capacity = (size_t)needed + 256 * sizeof(struct proc_fdinfo);
        struct proc_fdinfo *fds = calloc(1, capacity);
        if (!fds) { error = ENOMEM; }
        else {
            errno = 0;
            int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)capacity);
            stage = @"list-fds";
            error = bytes > 0 ? 0 : errno;
            out[@"listBytes"] = @(bytes);
            out[@"capacity"] = @(capacity);
            if (bytes > 0 && bytes < (int)capacity && bytes % sizeof(*fds) == 0) {
                unsigned queried = 0, failed = 0;
                NSMutableArray *failures = [NSMutableArray array];
                for (size_t i = 0; i < (size_t)bytes / sizeof(*fds); ++i) {
                    if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
                    struct socket_fdinfo info = {0};
                    errno = 0;
                    int count = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
                    ++queried;
                    if (count != sizeof(info)) {
                        ++failed;
                        [failures addObject:@{@"fd":@(fds[i].proc_fd), @"bytes":@(count), @"errno":@(errno)}];
                        continue;
                    }
                    struct socket_info *s = &info.psi;
                    if (s->soi_kind != SOCKINFO_TCP) continue;
                    struct tcp_sockinfo *tcp = &s->soi_proto.pri_tcp;
                    struct in_sockinfo *in = &tcp->tcpsi_ini;
                    if (ntohs((uint16_t)in->insi_lport) != 62078) continue;
                    char address[INET6_ADDRSTRLEN] = {0};
                    if (s->soi_family == AF_INET)
                        inet_ntop(AF_INET, &in->insi_laddr.ina_46.i46a_addr4, address, sizeof(address));
                    else if (s->soi_family == AF_INET6)
                        inet_ntop(AF_INET6, &in->insi_laddr.ina_6, address, sizeof(address));
                    [sockets addObject:@{@"fd":@(fds[i].proc_fd), @"family":@(s->soi_family),
                        @"address":[NSString stringWithUTF8String:address], @"tcpState":@(tcp->tcpsi_state),
                        @"options":@((uint16_t)s->soi_options), @"socketState":@((uint16_t)s->soi_state),
                        @"ipFlags":@(in->insi_flags), @"vflag":@(in->insi_vflag),
                        @"tcpFlags":@(tcp->tcpsi_flags), @"ipv6Ifindex":@(in->insi_v6.in6_ifindex),
                        @"queueLength":@(s->soi_qlen), @"incompleteQueue":@(s->soi_incqlen),
                        @"queueLimit":@(s->soi_qlimit), @"socketError":@(s->soi_error),
                        @"receiveBytes":@(s->soi_rcv.sbi_cc), @"receiveLimit":@(s->soi_rcv.sbi_hiwat)}];
                }
                out[@"queriedSockets"] = @(queried); out[@"failedSockets"] = @(failed);
                out[@"queryFailures"] = failures;
                stage = @"complete";
            } else if (bytes > 0) error = EOVERFLOW;
            free(fds);
        }
    } else if (needed >= 1024 * 1024) error = EOVERFLOW;
    out[@"stage"] = stage; out[@"errno"] = @(error);
    out[@"socketInfoSize"] = @(sizeof(struct socket_fdinfo));
    out[@"limitation"] = @"libproc does not expose IPv4 bound interface or all private policy flags";
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
    return [stage isEqual:@"complete"] && [out[@"failedSockets"] unsignedIntValue] == 0 ? 0 : 1;
}
// Darwin ifreq ABI: IFNAMSIZ name plus a 16-byte union, read-only GET operations.
struct probe_ifreq { char name[IFNAMSIZ]; union { uint64_t flags; uint32_t type[4]; } value; };
_Static_assert(sizeof(struct probe_ifreq) == 32, "Darwin ifreq ABI");
static int probeInterface(const char *name) {
    if (!name || strlen(name) >= IFNAMSIZ) return 2;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    NSMutableDictionary *out = [@{@"case":@"interface-policy", @"interface":[NSString stringWithUTF8String:name],
        @"uid":@(getuid()), @"index":@(if_nametoindex(name)), @"readOnly":@YES} mutableCopy];
    unsigned numbers[] = {142, 206, 159, 157};
    NSString *keys[] = {@"extended", @"extra", @"type", @"delegated"};
    int failed = fd < 0 ? 1 : 0;
    out[@"socketErrno"] = @(fd < 0 ? errno : 0);
    if (fd >= 0) for (unsigned i = 0; i < sizeof(numbers) / sizeof(numbers[0]); ++i) {
        struct probe_ifreq request = {0}; memcpy(request.name, name, strlen(name));
        unsigned long operation = _IOC(IOC_INOUT, 'i', numbers[i], sizeof(request));
        errno = 0; int result = ioctl(fd, operation, &request); int error = result < 0 ? errno : 0;
        NSMutableDictionary *value = [@{@"result":@(result), @"errno":@(error)} mutableCopy];
        if (!error) {
            if (i == 2) { value[@"type"] = @(request.value.type[0]); value[@"family"] = @(request.value.type[1]); value[@"subfamily"] = @(request.value.type[2]); }
            else if (i == 3) {
                unsigned delegated = request.value.type[0]; value[@"index"] = @(delegated);
                char delegatedName[IF_NAMESIZE] = {0};
                if (delegated && if_indextoname(delegated, delegatedName)) value[@"interface"] = [NSString stringWithUTF8String:delegatedName];
            } else value[@"flags"] = @(request.value.flags);
            if (i == 0) { value[@"restrictedReceive"] = @((request.value.flags & 0x80000) != 0); value[@"expensive"] = @((request.value.flags & 0x4000) != 0); }
        } else failed = 1;
        out[keys[i]] = value;
    }
    if (fd >= 0) close(fd);
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
    return failed;
}
static int probePolicy(void) {
    const char *names[] = {"kern.ipc.sorestrictrecv", "kern.ipc.sorestrictsend"};
    NSMutableDictionary *out = [@{@"case":@"socket-policy", @"readOnly":@YES, @"uid":@(getuid())} mutableCopy];
    int failed = 0;
    for (unsigned i = 0; i < 2; ++i) {
        int value = -1; size_t size = sizeof(value); errno = 0;
        int result = sysctlbyname(names[i], &value, &size, NULL, 0); int error = result < 0 ? errno : 0;
        out[[NSString stringWithUTF8String:names[i]]] = @{@"result":@(result), @"errno":@(error), @"size":@(size), @"value":@(value)};
        if (result < 0 || size != sizeof(value)) failed = 1;
    }
    NSData *json = [NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];
    puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
    return failed;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc == 2 && !strcmp(argv[1], "--socket-policy")) return probePolicy();
        if (argc == 3 && !strcmp(argv[1], "--interface-policy")) return probeInterface(argv[2]);
        if (argc == 3 && !strcmp(argv[1], "--listener")) {
            char *end = NULL; errno = 0;
            long pid = strtol(argv[2], &end, 10);
            if (errno || !end || *end || pid < 1 || pid > INT32_MAX) return 2;
            return probeListener((pid_t)pid);
        }
        if (argc == 5 && !strcmp(argv[1], "--tunnel-self-test")) {
            probeLockdownBind(argv[2], argv[4]);
            probeBoundTarget(@"tunnel-address-listener", argv[2], argv[4], 2u, argv[3]);
            probeBoundTarget(@"tunnel-scoped-address-listener", argv[2], argv[4], 3u, argv[3]);
            probeBoundTarget(@"tunnel-wildcard-listener", argv[2], argv[4], 6u, argv[3]);
            probeBoundTarget(@"tunnel-scoped-wildcard-listener", argv[2], argv[4], 7u, argv[3]);
            probeBoundSelf(@"tunnel-local-control", argv[2], argv[4], 0u);
            probeBoundSelf(@"loopback-control", "127.0.0.1", "lo0", 0u);
            return 0; // Each JSON result reports its own transport outcome.
        }
        if ((argc == 4 || argc == 5) && !strcmp(argv[1], "--query-interface")) {
            probeAddressOnInterface(@"interface-query-type", argv[2], argc == 5 ? argv[4] : NULL, NO, NO, AF_INET, 0, argv[3]);
            return 0; // Protocol outcome is reported by stage, errno and queryTypeOK in JSON.
        }
        if (argc == 4 && !strcmp(argv[1], "--route-scope")) {
            return probeRouteScoped(@"scoped-target-route", argv[2], argv[3]);
        }
        if (argc == 3 && !strcmp(argv[1], "--route-target")) {
            return probeRouteScoped(@"target-route", argv[2], NULL);
        }
        if (argc > 1 && !strcmp(argv[1], "--routes")) {
            probeRoute(@"loopback-route", "127.0.0.1");
            struct ifaddrs *items = NULL;
            if (getifaddrs(&items)) return 1;
            for (struct ifaddrs *p = items; p; p = p->ifa_next) {
                if (!p->ifa_addr || !p->ifa_name || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP)) continue;
                char ip[INET_ADDRSTRLEN];
                if (!inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof(ip))) continue;
                NSString *name = [NSString stringWithUTF8String:p->ifa_name];
                NSDictionary *meta = @{@"case":@"interface", @"interface":name, @"flags":@(p->ifa_flags),
                    @"pointToPoint":@((p->ifa_flags & IFF_POINTOPOINT) != 0), @"loopback":@((p->ifa_flags & IFF_LOOPBACK) != 0)};
                NSData *data = [NSJSONSerialization dataWithJSONObject:meta options:NSJSONWritingSortedKeys error:NULL];
                puts([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding].UTF8String);
                probeRoute([name stringByAppendingString:@"-route"], ip);
            }
            freeifaddrs(items); return 0;
        }
        if (argc > 1 && !strcmp(argv[1], "--bound-self-test")) {
            struct ifaddrs *items = NULL;
            if (getifaddrs(&items)) return 1;
            NSMutableSet *tested = [NSMutableSet set];
            for (struct ifaddrs *p = items; p; p = p->ifa_next) {
                if (!p->ifa_addr || !p->ifa_name || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP)) continue;
                if (strcmp(p->ifa_name, "en0") && strncmp(p->ifa_name, "pdp_ip", 6)) continue;
                char ip[INET_ADDRSTRLEN];
                if (!inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof(ip))) continue;
                NSString *key = [NSString stringWithUTF8String:ip];
                if ([tested containsObject:key]) continue;
                NSString *name = [NSString stringWithUTF8String:p->ifa_name];
                probeBoundSelf([name stringByAppendingString:@"-listener-address"], ip, p->ifa_name, 0);
                probeBoundSelf([name stringByAppendingString:@"-client-bound-if"], ip, p->ifa_name, 2u);
                probeBoundSelf([name stringByAppendingString:@"-listener-bound-if"], ip, p->ifa_name, 1u);
                probeBoundSelf([name stringByAppendingString:@"-both-bound-if"], ip, p->ifa_name, 3u);
            }
            freeifaddrs(items); return 0;
        }
        if (argc > 1 && !strcmp(argv[1], "--self-test")) {
            probeSelf(@"self-loopback", "127.0.0.1", NO);
            struct ifaddrs *items = NULL;
            if (getifaddrs(&items)) return 1;
            NSMutableSet *tested = [NSMutableSet set];
            for (struct ifaddrs *p = items; p; p = p->ifa_next) {
                if (!p->ifa_addr || !p->ifa_name || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP)) continue;
                if (strcmp(p->ifa_name, "en0") && strncmp(p->ifa_name, "pdp_ip", 6)) continue;
                char ip[INET_ADDRSTRLEN];
                if (!inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof(ip))) continue;
                NSString *key = [NSString stringWithUTF8String:ip];
                if ([tested containsObject:key]) continue;
                [tested addObject:key];
                NSString *name = [NSString stringWithUTF8String:p->ifa_name];
                probeSelf([name stringByAppendingString:@"-self-direct"], ip, NO);
                probeSelf([name stringByAppendingString:@"-self-bound-loopback"], ip, YES);
            }
            freeifaddrs(items); return 0;
        }
        probe(@"loopback-default", "127.0.0.1", NULL, NO);
        probe(@"lockdown-unix", "/var/run/lockdown.sock", NULL, YES);
        struct ifaddrs *interfaces = NULL;
        if (getifaddrs(&interfaces)) return 1;
        probeAddress(@"ipv6-loopback-default", "::1", NULL, NO, NO, AF_INET6, 0);
        NSMutableSet *seen = [NSMutableSet set];
        unsigned int ipv6Cases = 0;
        for (struct ifaddrs *p = interfaces; p; p = p->ifa_next) {
            if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET6 && (p->ifa_flags & IFF_UP) &&
                p->ifa_name && (!strcmp(p->ifa_name, "en0") || !strncmp(p->ifa_name, "pdp_ip", 6)) && ipv6Cases < 12) {
                struct sockaddr_in6 v = *(struct sockaddr_in6 *)p->ifa_addr;
                unsigned int scope = if_nametoindex(p->ifa_name);
                if (IN6_IS_ADDR_LINKLOCAL(&v.sin6_addr)) {
                    v.sin6_addr.s6_addr[2] = 0; v.sin6_addr.s6_addr[3] = 0;
                }
                char ip6[INET6_ADDRSTRLEN];
                if (!inet_ntop(AF_INET6, &v.sin6_addr, ip6, sizeof(ip6))) continue;
                NSString *key6 = [NSString stringWithFormat:@"%s-%s", p->ifa_name, ip6];
                if ([seen containsObject:key6]) continue;
                [seen addObject:key6]; ipv6Cases++;
                NSString *name6 = [NSString stringWithFormat:@"%s-ipv6-%u", p->ifa_name, ipv6Cases];
                probeAddress([name6 stringByAppendingString:@"-direct"], ip6, NULL, NO, NO, AF_INET6, scope);
                probeAddress([name6 stringByAppendingString:@"-bound-loopback"], "::1", ip6, NO, NO, AF_INET6, scope);
                probeAddress([name6 stringByAppendingString:@"-lo0-bound-loopback"], "::1", ip6, NO, YES, AF_INET6, scope);
            }
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP)) continue;
            if (strcmp(p->ifa_name, "en0") && strncmp(p->ifa_name, "pdp_ip", 6)) continue;
            char ip[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof(ip))) continue;
            NSString *key = [NSString stringWithUTF8String:ip]; if ([seen containsObject:key]) continue; [seen addObject:key];
            NSString *name = [NSString stringWithUTF8String:p->ifa_name];
            probe([name stringByAppendingString:@"-direct"], ip, NULL, NO);
            probe([name stringByAppendingString:@"-bound-loopback"], "127.0.0.1", ip, NO);
            probe([name stringByAppendingString:@"-bound-alias"], "127.0.0.2", ip, NO);
            probeScoped([name stringByAppendingString:@"-lo0-bound-loopback"], "127.0.0.1", ip, NO, YES);
            probeScoped([name stringByAppendingString:@"-lo0-direct"], ip, NULL, NO, YES);
        }
        freeifaddrs(interfaces);
    }
    return 0;
}
