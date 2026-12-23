#import <Foundation/Foundation.h>

// SideStore-side (or injected IPA) hook installer: makes SideStore use the
// non-VPN remote-server mode pointed at this device, and redirects lockdownd
// (62078) connects to the local proxy port. Safe to call more than once.
void SRAInstallLocalAccess(void);
