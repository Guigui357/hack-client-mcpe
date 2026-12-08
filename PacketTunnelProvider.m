//
// PacketTunnelProvider.m
// Target: Network Extension > Packet Tunnel Provider
//
// IMPORTANT:
// - This extension requires Apple's com.apple.developer.networking.networkextension
//   entitlement (packet-tunnel-provider). Ordinary AltStore signing does not grant it.
// - This is a routing/inspection scaffold, not a production VPN gateway.
// - It routes one configured IPv4 destination only; it does not handle IPv6 or DNS.
// - A real remote gateway protocol, authentication, encryption and replay protection
//   must be implemented before sending traffic over an untrusted network.
//

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <Network/Network.h>
#import <arpa/inet.h>
#import <stdint.h>

@interface PacketTunnelProvider : NEPacketTunnelProvider
@property(nonatomic, strong) dispatch_queue_t workQueue;
@property(nonatomic, strong) NWUDPSession *gatewaySession;
@property(nonatomic, assign) BOOL stopping;
@end

@implementation PacketTunnelProvider

- (void)startTunnelWithOptions:(NSDictionary<NSString *, NSObject *> *)options
             completionHandler:(void (^)(NSError * _Nullable error))completionHandler {

    self.workQueue = dispatch_queue_create(
        "com.example.mcpeproxy.tunnel",
        DISPATCH_QUEUE_SERIAL
    );

    self.stopping = NO;

    NETunnelProviderProtocol *proto =
        (NETunnelProviderProtocol *)self.protocolConfiguration;

    NSDictionary *cfg = proto.providerConfiguration ?: @{};

    NSString *host = cfg[@"remoteHost"];
    NSNumber *portNumber = cfg[@"remotePort"];
    NSString *gameIP = cfg[@"gameServerIPv4"];

    if (host.length == 0 || portNumber == nil || gameIP.length == 0) {
        completionHandler([NSError errorWithDomain:@"MCPEProxy"
                                               code:1
                                           userInfo:@{
            NSLocalizedDescriptionKey:
                @"Configure remoteHost, remotePort e gameServerIPv4."
        }]);
        return;
    }

    if (portNumber.integerValue < 1 || portNumber.integerValue > 65535) {
        completionHandler([NSError errorWithDomain:@"MCPEProxy"
                                               code:3
                                           userInfo:@{
            NSLocalizedDescriptionKey:
                @"A porta UDP precisa estar entre 1 e 65535."
        }]);
        return;
    }

    struct in_addr parsed;

    if (inet_pton(AF_INET, gameIP.UTF8String, &parsed) != 1) {
        completionHandler([NSError errorWithDomain:@"MCPEProxy"
                                               code:2
                                           userInfo:@{
            NSLocalizedDescriptionKey:
                @"gameServerIPv4 precisa ser um IPv4 literal."
        }]);
        return;
    }

    NEPacketTunnelNetworkSettings *settings =
        [[NEPacketTunnelNetworkSettings alloc]
            initWithTunnelRemoteAddress:host];

    NEIPv4Settings *ipv4 =
        [[NEIPv4Settings alloc]
            initWithAddresses:@[@"10.77.0.2"]
                  subnetMasks:@[@"255.255.255.0"]];

    NEIPv4Route *route =
        [[NEIPv4Route alloc] initWithDestinationAddress:gameIP
                                             subnetMask:@"255.255.255.255"];

    ipv4.includedRoutes = @[route];

    settings.IPv4Settings = ipv4;
    settings.MTU = @1280;

    NWHostEndpoint *endpoint =
        [NWHostEndpoint endpointWithHostname:host
                                        port:portNumber.stringValue];

    self.gatewaySession =
        [self createUDPSessionToEndpoint:endpoint
                            fromEndpoint:nil];

    [self.gatewaySession setReadHandler:^(NSArray<NSData *> *datagrams) {
        for (NSData *datagram in datagrams) {
            NSLog(@"[MCPEProxy] Gateway recebeu %lu bytes",
                  (unsigned long)datagram.length);
        }
    } maxDatagrams:32];

    NWParameters *parameters = [NWParameters UDP];
    
    self.gatewayConnection =
        [[NWConnection alloc] initWithEndpoint:endpoint
                                    parameters:parameters];

    __weak typeof(self) weakSelf = self;

    self.gatewayConnection.stateUpdateHandler =
        ^(NWConnectionState state, NSError * _Nullable error) {

            __strong typeof(weakSelf) strongSelf = weakSelf;

            if (!strongSelf) {
                return;
            }

            switch (state) {

                case NWConnectionStateReady:
                    NSLog(@"[MCPEProxy] Gateway UDP conectado.");

                    [strongSelf.packetFlow
                        readPacketsWithCompletionHandler:
                        ^(NSArray<NSData *> *packets,
                          NSArray<NSNumber *> *protocols) {

                            [strongSelf handlePackets:packets
                                            protocols:protocols];
                        }];
                    break;

                case NWConnectionStateFailed:
                    NSLog(@"[MCPEProxy] Gateway falhou: %@", error);

                    if (!strongSelf.stopping) {
                        [strongSelf cancelTunnelWithError:error];
                    }
                    break;

                case NWConnectionStateCancelled:
                    NSLog(@"[MCPEProxy] Gateway cancelado.");
                    break;

                default:
                    break;
            }
        };

    [self.gatewayConnection startWithQueue:self.workQueue];

    [self applyNetworkSettings:settings
             completionHandler:^(NSError * _Nullable error) {

        if (error) {
            NSLog(@"[MCPEProxy] Erro nas configurações: %@", error);

            [self.gatewayConnection cancel];

            completionHandler(error);
            return;
        }

        NSLog(@"[MCPEProxy] Configurações de rede aplicadas.");
    }];
}

- (void)handlePackets:(NSArray<NSData *> *)packets
            protocols:(NSArray<NSNumber *> *)protocols {
    if (self.stopping) return;

    [packets enumerateObjectsUsingBlock:^(NSData *packet, NSUInteger idx, BOOL *stop) {
        sa_family_t family = protocols[idx].intValue;
        if (family != AF_INET || packet.length < 20) return;

        const uint8_t *b = packet.bytes;
        if ((b[0] >> 4) != 4 || b[9] != IPPROTO_UDP) return;

        // Lab framing only: "MCP1" + family(1) + payload length(2) + raw IP packet.
        // Not authenticated/encrypted. Do not expose this protocol to the Internet.
        NSMutableData *frame = [NSMutableData dataWithBytes:"MCP1" length:4];
        uint8_t fam = (uint8_t)AF_INET;
        uint16_t len = htons((uint16_t)MIN(packet.length, UINT16_MAX));
        [frame appendBytes:&fam length:1];
        [frame appendBytes:&len length:2];
        [frame appendData:packet];

        [self.gatewaySession writeDatagram:frame
                     completionHandler:^(NSError * _Nullable error) {
            if (error) {
                NSLog(@"[MCPEProxy] Erro ao enviar datagrama: %@", error);
            }
        }];
    }];

    [self.packetFlow readPacketsWithCompletionHandler:^(NSArray<NSData *> *next,
                                                        NSArray<NSNumber *> *nextProtocols) {
        [self handlePackets:next protocols:nextProtocols];
    }];
}

- (void)stopTunnelWithReason:(NEProviderStopReason)reason
           completionHandler:(void (^)(void))completionHandler {
    self.stopping = YES;
    [self.gatewaySession cancel];
    self.gatewaySession = nil;
    completionHandler();
}

@end
