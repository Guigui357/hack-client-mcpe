
//
// PacketTunnelProvider.m
// Target: MCPEPacketTunnel
//
// Objective-C / NetworkExtension
//
// Transporte MCP1:
//   [4 bytes: "MCP1"]
//   [1 byte: AF_INET]
//   [2 bytes: tamanho do pacote IPv4, network byte order]
//   [N bytes: pacote IPv4 original]
//
// Este código é um protótipo de túnel UDP.
// O gateway remoto precisa implementar o mesmo formato MCP1.
//

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <arpa/inet.h>
#import <stdint.h>
#import <string.h>

@interface PacketTunnelProvider : NEPacketTunnelProvider

@property(nonatomic, strong) dispatch_queue_t workQueue;
@property(nonatomic, strong) NWUDPSession *gatewaySession;
@property(nonatomic, assign) BOOL stopping;

@property(nonatomic, copy) NSString *gameServerIPv4;
@property(nonatomic, copy) NSString *tunnelIPv4;

@end


@implementation PacketTunnelProvider

#pragma mark - Startup

- (void)startTunnelWithOptions:(NSDictionary<NSString *, NSObject *> *)options
             completionHandler:(void (^)(NSError * _Nullable error))completionHandler {

    self.workQueue = dispatch_queue_create(
        "com.guigui.mcpeproxy.tunnel",
        DISPATCH_QUEUE_SERIAL
    );

    self.stopping = NO;
    self.tunnelIPv4 = @"10.77.0.2";

    NETunnelProviderProtocol *proto =
        (NETunnelProviderProtocol *)self.protocolConfiguration;

    NSDictionary *cfg = proto.providerConfiguration ?: @{};

    NSString *host = cfg[@"remoteHost"];
    NSNumber *portNumber = cfg[@"remotePort"];
    NSString *gameIP = cfg[@"gameServerIPv4"];

    if (host.length == 0 ||
        portNumber == nil ||
        gameIP.length == 0) {

        completionHandler([NSError errorWithDomain:@"MCPEProxy"
                                               code:1
                                           userInfo:@{
            NSLocalizedDescriptionKey:
                @"Configure remoteHost, remotePort e gameServerIPv4."
        }]);

        return;
    }

    if (portNumber.integerValue < 1 ||
        portNumber.integerValue > 65535) {

        completionHandler([NSError errorWithDomain:@"MCPEProxy"
                                               code:2
                                           userInfo:@{
            NSLocalizedDescriptionKey:
                @"A porta UDP precisa estar entre 1 e 65535."
        }]);

        return;
    }

    struct in_addr parsedGameIP;

    if (inet_pton(AF_INET, gameIP.UTF8String, &parsedGameIP) != 1) {

        completionHandler([NSError errorWithDomain:@"MCPEProxy"
                                               code:3
                                           userInfo:@{
            NSLocalizedDescriptionKey:
                @"gameServerIPv4 precisa ser um IPv4 válido."
        }]);

        return;
    }

    self.gameServerIPv4 = gameIP;

    NEPacketTunnelNetworkSettings *settings =
        [[NEPacketTunnelNetworkSettings alloc]
            initWithTunnelRemoteAddress:host];

    NEIPv4Settings *ipv4 =
        [[NEIPv4Settings alloc]
            initWithAddresses:@[self.tunnelIPv4]
                  subnetMasks:@[@"255.255.255.0"]];

    NEIPv4Route *route =
        [[NEIPv4Route alloc]
            initWithDestinationAddress:gameIP
                             subnetMask:@"255.255.255.255"];

    ipv4.includedRoutes = @[route];

    settings.IPv4Settings = ipv4;
    settings.MTU = @1280;

    [self setTunnelNetworkSettings:settings
                 completionHandler:^(NSError * _Nullable error) {
        if (error) {

            NSLog(@"[MCPEProxy] Erro nas configurações: %@", error);

            completionHandler(error);
            return;
        }

        NSLog(@"[MCPEProxy] Configurações de rede aplicadas.");

        NWHostEndpoint *endpoint =
            [NWHostEndpoint endpointWithHostname:host
                                            port:portNumber.stringValue];

        self.gatewaySession =
            [self createUDPSessionToEndpoint:endpoint
                                fromEndpoint:nil];

        if (!self.gatewaySession) {

            NSError *sessionError =
                [NSError errorWithDomain:@"MCPEProxy"
                                    code:4
                                userInfo:@{
                    NSLocalizedDescriptionKey:
                        @"Não foi possível criar a sessão UDP."
                }];

            completionHandler(sessionError);
            return;
        }

        __weak typeof(self) weakSelf = self;

        [self.gatewaySession setReadHandler:^(NSArray<NSData *> * _Nullable datagrams,
                                              NSError * _Nullable error) {

            __strong typeof(weakSelf) strongSelf = weakSelf;

            if (!strongSelf || strongSelf.stopping) {
                return;
            }

            if (error) {
                NSLog(@"[MCPEProxy] Erro ao receber datagramas: %@", error);
                return;
            }

            if (datagrams.count > 0) {
                [strongSelf handleIncomingDatagrams:datagrams];
            }

        } maxDatagrams:32];

        NSLog(@"[MCPEProxy] Sessão UDP criada.");

        completionHandler(nil);

        [self startPacketReading];
    }];
}


#pragma mark - Outgoing packets

- (void)startPacketReading {

    if (self.stopping) {
        return;
    }

    __weak typeof(self) weakSelf = self;

    [self.packetFlow readPacketsWithCompletionHandler:
        ^(NSArray<NSData *> *packets,
          NSArray<NSNumber *> *protocols) {

        __strong typeof(weakSelf) strongSelf = weakSelf;

        if (!strongSelf || strongSelf.stopping) {
            return;
        }

        [strongSelf handleOutgoingPackets:packets
                                protocols:protocols];

    }];
}


- (void)handleOutgoingPackets:(NSArray<NSData *> *)packets
                    protocols:(NSArray<NSNumber *> *)protocols {

    if (self.stopping || !self.gatewaySession) {
        return;
    }

    NSUInteger count = MIN(packets.count, protocols.count);

    for (NSUInteger i = 0; i < count; i++) {

        NSData *packet = packets[i];

        sa_family_t family = (sa_family_t)protocols[i].intValue;

        if (family != AF_INET) {
            continue;
        }

        if (![self isValidIPv4UDPPacket:packet
                         expectedSource:self.tunnelIPv4
                    expectedDestination:self.gameServerIPv4]) {

            continue;
        }

        if (packet.length > UINT16_MAX) {
            continue;
        }

        NSMutableData *frame =
            [NSMutableData dataWithBytes:"MCP1" length:4];

        uint8_t packetFamily = (uint8_t)AF_INET;

        uint16_t packetLength =
            htons((uint16_t)packet.length);

        [frame appendBytes:&packetFamily length:1];
        [frame appendBytes:&packetLength length:2];
        [frame appendData:packet];

        [self.gatewaySession writeDatagram:frame
                         completionHandler:
            ^(NSError * _Nullable error) {

            if (error) {

                NSLog(@"[MCPEProxy] Erro ao enviar pacote: %@",
                      error);
            }
        }];
    }

    [self startPacketReading];
}


#pragma mark - Incoming datagrams

- (void)handleIncomingDatagrams:(NSArray<NSData *> *)datagrams {

    if (self.stopping) {
        return;
    }

    for (NSData *datagram in datagrams) {

        if (self.stopping) {
            return;
        }

        NSData *packet =
            [self decodeMCP1Frame:datagram];

        if (!packet) {
            NSLog(@"[MCPEProxy] Datagrama MCP1 inválido.");
            continue;
        }

        BOOL written =
            [self.packetFlow writePackets:@[packet]
                             withProtocols:@[@(AF_INET)]];

        if (!written) {

            NSLog(@"[MCPEProxy] Falha ao reinjetar pacote IPv4.");
            continue;
        }

        NSLog(@"[MCPEProxy] Pacote reinjetado: %lu bytes.",
              (unsigned long)packet.length);
    }
}


#pragma mark - MCP1 validation

- (NSData *)decodeMCP1Frame:(NSData *)frame {

    const NSUInteger headerLength = 7;

    if (!frame || frame.length < headerLength) {
        return nil;
    }

    const uint8_t *bytes = frame.bytes;

    // Magic bytes: MCP1

    if (memcmp(bytes, "MCP1", 4) != 0) {
        return nil;
    }

    // IPv4 family

    if (bytes[4] != (uint8_t)AF_INET) {
        return nil;
    }

    // Declared packet length

    uint16_t networkLength = 0;

    memcpy(&networkLength, bytes + 5, sizeof(networkLength));

    uint16_t declaredLength = ntohs(networkLength);

    if (declaredLength < 20 ||
        declaredLength > UINT16_MAX) {

        return nil;
    }

    if (frame.length != headerLength + declaredLength) {
        return nil;
    }

    NSData *packet =
        [frame subdataWithRange:
            NSMakeRange(headerLength, declaredLength)];

    // Validate the actual IPv4/UDP packet.

    if (![self isValidIPv4UDPPacket:packet
                     expectedSource:self.gameServerIPv4
                expectedDestination:self.tunnelIPv4]) {

        return nil;
    }

    return packet;
}


#pragma mark - IPv4 / UDP validation

- (BOOL)isValidIPv4UDPPacket:(NSData *)packet
              expectedSource:(NSString *)expectedSource
         expectedDestination:(NSString *)expectedDestination {

    if (!packet || packet.length < 28) {
        return NO;
    }

    const uint8_t *bytes = packet.bytes;

    // IPv4 version

    uint8_t version = bytes[0] >> 4;

    if (version != 4) {
        return NO;
    }

    // IPv4 header length

    NSUInteger headerLength =
        (NSUInteger)(bytes[0] & 0x0F) * 4;

    if (headerLength < 20 ||
        headerLength > packet.length - 8) {

        return NO;
    }

    // Total IPv4 packet length

    uint16_t networkTotalLength = 0;

    memcpy(&networkTotalLength,
           bytes + 2,
           sizeof(networkTotalLength));

    uint16_t totalLength = ntohs(networkTotalLength);

    if (totalLength != packet.length ||
        totalLength < headerLength + 8) {

        return NO;
    }

    // UDP protocol

    if (bytes[9] != IPPROTO_UDP) {
        return NO;
    }

    // Reject fragmented IPv4 packets.
    // Fragment reassembly is not implemented here.

    uint16_t fragmentField = 0;

    memcpy(&fragmentField,
           bytes + 6,
           sizeof(fragmentField));

    fragmentField = ntohs(fragmentField);

    if ((fragmentField & 0x3FFF) != 0) {
        return NO;
    }

    // UDP length

    uint16_t networkUDPLength = 0;

    memcpy(&networkUDPLength,
           bytes + headerLength + 4,
           sizeof(networkUDPLength));

    uint16_t udpLength = ntohs(networkUDPLength);

    if (udpLength != totalLength - headerLength ||
        udpLength < 8) {

        return NO;
    }

    // Expected source and destination addresses

    struct in_addr sourceAddress;
    struct in_addr destinationAddress;

    if (inet_pton(AF_INET,
                  expectedSource.UTF8String,
                  &sourceAddress) != 1) {

        return NO;
    }

    if (inet_pton(AF_INET,
                  expectedDestination.UTF8String,
                  &destinationAddress) != 1) {

        return NO;
    }

    if (memcmp(bytes + 12,
               &sourceAddress.s_addr,
               sizeof(sourceAddress.s_addr)) != 0) {

        return NO;
    }

    if (memcmp(bytes + 16,
               &destinationAddress.s_addr,
               sizeof(destinationAddress.s_addr)) != 0) {

        return NO;
    }

    return YES;
}


#pragma mark - Shutdown

- (void)stopTunnelWithReason:(NEProviderStopReason)reason
           completionHandler:(void (^)(void))completionHandler {

    self.stopping = YES;

    [self.gatewaySession cancel];
    self.gatewaySession = nil;

    NSLog(@"[MCPEProxy] Túnel encerrado. Motivo: %ld",
          (long)reason);

    completionHandler();
}

@end
