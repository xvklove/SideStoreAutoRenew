#pragma once
#import <Foundation/Foundation.h>
#import <sys/socket.h>
void SRAStartRelayServer(void);
void SRAInstallRelayClient(NSString *host);
void SRAInstallNativeVPNConnectHook(void);
