// Minimal Darwin libproc socket ABI from apple-oss-distributions/xnu bsd/sys/proc_info.h.
// No kernel pointer values are emitted. arm64 layout only.
#include <stdint.h>
#include <sys/types.h>
#include <netinet/in.h>
extern int proc_pidinfo(int, int, uint64_t, void *, int);
extern int proc_pidfdinfo(int, int, int, void *, int);
#define PROC_PIDLISTFDS 1
#define PROC_PIDFDSOCKETINFO 3
#define PROX_FDTYPE_SOCKET 2
#define SOCKINFO_TCP 2
struct proc_fdinfo { int32_t proc_fd; uint32_t proc_fdtype; };
struct probe_fileinfo { uint32_t flags, status; int64_t offset; int32_t type; uint32_t guard; };
struct probe_stat { uint64_t storage[17]; };
struct probe_in4in6 { uint32_t padding[3]; struct in_addr i46a_addr4; };
struct in_sockinfo {
    int insi_fport, insi_lport; uint64_t insi_gencnt;
    uint32_t insi_flags, insi_flow;
    uint8_t insi_vflag, insi_ip_ttl; uint32_t rfu_1;
    union { struct probe_in4in6 ina_46; struct in6_addr ina_6; } insi_faddr, insi_laddr;
    struct { uint8_t tos; } insi_v4;
    struct { uint8_t hlim; int cksum; uint16_t in6_ifindex; int16_t hops; } insi_v6;
};
struct tcp_sockinfo {
    struct in_sockinfo tcpsi_ini;
    int tcpsi_state, timers[4], mss; uint32_t tcpsi_flags, reserved;
    uint64_t opaque;
};
struct probe_sockbuf {
    uint32_t sbi_cc, sbi_hiwat, mbcnt, mbmax, lowat;
    int16_t flags, timeo;
};
struct socket_info {
    struct probe_stat stat;
    uint64_t opaque_socket, opaque_pcb;
    int soi_type, soi_protocol, soi_family;
    int16_t soi_options, linger, soi_state, soi_qlen, soi_incqlen, soi_qlimit, timeo;
    uint16_t soi_error; uint32_t oobmark;
    struct probe_sockbuf soi_rcv, soi_snd;
    int soi_kind; uint32_t reserved;
    union { struct tcp_sockinfo pri_tcp; uint64_t unix_storage[66]; } soi_proto;
};
struct socket_fdinfo { struct probe_fileinfo pfi; struct socket_info psi; };
_Static_assert(sizeof(struct in_sockinfo) == 80, "Darwin in_sockinfo ABI");
_Static_assert(sizeof(struct tcp_sockinfo) == 120, "Darwin tcp_sockinfo ABI");
_Static_assert(__builtin_offsetof(struct socket_info, soi_proto) == 240, "Darwin socket union offset");
_Static_assert(sizeof(struct socket_fdinfo) == 792, "Darwin socket_fdinfo ABI");
