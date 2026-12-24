# Route recovery review — 2026-11-29

Status: mutation remains disabled. This is a source review of XNU tag xnu-8792.81.2, not proof that the running iOS kernel has identical behavior.

## Sources

- https://github.com/apple-oss-distributions/xnu/blob/xnu-8792.81.2/bsd/net/rtsock.c — route_output RTM_GET/RTM_CHANGE and rt_setif.
- https://github.com/apple-oss-distributions/xnu/blob/xnu-8792.81.2/bsd/net/if.c — ifaof_ifpforaddr and link_rtrequest.

## Finding: request IFA is not the expected GET IFA

The helper currently constructs a temporary request with a lo0 AF_LINK gateway and IFP, but with the cellular IPv4 address as IFA. Its recovery guard compares the subsequent GET to this request, adjusting only interface index and MTU.

In the reviewed source, RTM_CHANGE calls rt_setgate followed by rt_setif. rt_setif resolves the supplied IFP and calls ifaof_ifpforaddr on that interface. ifaof_ifpforaddr can return a same-family fallback address even if the supplied address is not an exact or subnet match. rt_setif can assign that selected ifaddr and update the interface and unlocked MTU. Interface callbacks can make additional adjustments.

RTM_GET reports IFP from the selected interface's if_lladdr, IFA from rt->rt_ifa->ifa_addr, and index from the actual interface. It does not promise to echo the request's IFA or IFP bytes.

The end of rt_setif also contains a workaround for local host routes on loopback: when reached and its conditions hold, it can select the destination's owning ifaddr without changing rt_ifp. However, the changed-ifaddr branch returns before reaching that workaround. The final IFA therefore depends on the branch and callbacks; neither a loopback IFA nor a cellular IFA should be assumed from the request alone.

Consequently, a plausible lo0 result has its own IPv4 IFA rather than the requested cellular IFA. That would fail the current strict identity guard and skip restoration with ESTALE, even if the temporary change was made by this helper. This is a source-supported risk, not an observed CHANGE result. The existing 16 synthetic tests preserve the requested IFA and do not establish this kernel behavior.

## Finding: partial changes need recovery even after an error

RTM_CHANGE updates the gateway before calling rt_setif and rt_setmetrics. The source does not show a transaction rolling all of those steps back if a later operation fails. The current temporary request uses rtm_inits=0, so this review has not identified a reachable rt_setmetrics error for that exact request; the ordering alone does not prove a partial failure will occur. Marking mutationAttempted before exchange is still appropriate because an acknowledgement timeout does not establish the resulting state. Requiring a complete match to the final temporary plan also leaves gateway-only or otherwise unexpected intermediate snapshots unrecognized. Do not treat an error acknowledgement as evidence of no change.

## Finding: recovery checks are not atomic

Each helper GET and CHANGE is a separate routing-socket operation. Kernel locking within route_output does not join the helper's preceding GET and subsequent CHANGE into an atomic comparison-and-change. Another actor can change the route between them. Current matching is a best-effort conflict check, not proof of ownership.

## Required before enabling a real experiment

1. Separate the temporary request from a predicted GET identity. Capture lo0's link-layer and IPv4 addresses read-only; account for source-supported interface/IFA selection rather than treating a request echo as a kernel snapshot.
2. Specify recognition and recovery for intermediate states, including gateway-only changes. Blindly allowing any lo0 route or ignoring IFA would discard the current conflict protection and is not an adequate fix.
3. Bound and log post-restoration verification retries. A failed GET must remain an unverified result, not success. Keep send errors distinct from independent verification.
4. Define what happens when recovery refuses a partial or conflicting state. A real experiment is not ready while its own successful or partial change can become unrecoverable under its guard.
5. Keep mutation disabled while these decisions are unresolved. Synthetic tests and successful GET rehearsals do not prove CHANGE, restoration, cellular protocol transport or renewal.

## Scope of this review

No route write, root command, service restart or runtime configuration change was performed for this review. The AF_LINK byte layout and IFA hypotheses have not been observed after a real CHANGE on this device.
