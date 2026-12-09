//
// MCPEProxy.m
// Aplicativo principal iOS — Objective-C / UIKit
//
// Inclui:
// - Interface do aplicativo
// - Configuração e controle de NEPacketTunnelProvider
// - Gerenciador de módulos
// - Detector de comandos em payloads cujo texto esteja visível em UTF-8
// - Registro de pacotes/metadados e visualização hexadecimal
//
// LIMITAÇÕES IMPORTANTES:
// 1. Este arquivo NÃO captura sozinho o tráfego de outro aplicativo.
//    A captura exige a extensão Packet Tunnel em um target separado.
// 2. Packet Tunnel exige entitlement Apple
//    com.apple.developer.networking.networkextension (packet-tunnel-provider).
//    Assinatura comum do AltStore normalmente não fornece esse entitlement.
// 3. Bedrock pode criptografar o tráfego da sessão. Este código NÃO descriptografa
//    tráfego, não extrai chaves e não altera conteúdo criptografado.
// 4. A extensão precisa de um gateway remoto compatível e seguro. O framing
//    experimental MCP1 do exemplo anterior não é adequado para Internet pública.
// 5. Altere kPacketTunnelBundleIdentifier para o Bundle Identifier real da extensão.
//

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <arpa/inet.h>

#pragma mark - Constants

static NSString * const kPacketTunnelBundleIdentifier =
    @"com.guigui.MCPEProxy.PacketTunnel"; // Ajustar ao Bundle ID da extensão.

static NSString * const kMCPELogDidChangeNotification =
    @"MCPEProxyLogDidChangeNotification";

static NSUInteger const kMaximumLogEntries = 500;

#pragma mark - Packet Log Model

@interface MCPEPacketLogEntry : NSObject
@property(nonatomic, copy) NSString *timestamp;
@property(nonatomic, copy) NSString *direction;
@property(nonatomic, copy) NSString *summary;
@property(nonatomic, copy) NSString *hex;
@property(nonatomic, assign) NSUInteger byteCount;
@end

@implementation MCPEPacketLogEntry
@end

#pragma mark - Module Manager + Visible Command Detector

@interface MCPECommandEngine : NSObject
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSNumber *> *modules;
@property(nonatomic, strong) dispatch_queue_t queue;

- (NSArray<NSString *> *)moduleNames;
- (BOOL)isModuleEnabled:(NSString *)module;
- (BOOL)setModule:(NSString *)module enabled:(BOOL)enabled;
- (NSString * _Nullable)detectCommandInVisiblePayload:(NSData *)payload;
- (BOOL)processVisiblePayload:(NSData *)payload result:(NSString * _Nullable * _Nullable)result;
@end

@implementation MCPECommandEngine

- (instancetype)init {
    self = [super init];
    if (self) {
        _queue = dispatch_queue_create("com.example.mcpeproxy.modules", DISPATCH_QUEUE_SERIAL);
        _modules = [@{
            @"fps": @NO,
            @"coords": @NO,
            @"keystrokes": @NO,
            @"packet_monitor": @NO
        } mutableCopy];
    }
    return self;
}

- (NSArray<NSString *> *)moduleNames {
    return @[@"fps", @"coords", @"keystrokes", @"packet_monitor"];
}

- (BOOL)isModuleEnabled:(NSString *)module {
    if (module.length == 0) return NO;
    __block BOOL enabled = NO;
    dispatch_sync(self.queue, ^{
        enabled = [self.modules[module] boolValue];
    });
    return enabled;
}

- (BOOL)setModule:(NSString *)module enabled:(BOOL)enabled {
    if (module.length == 0) return NO;

    __block BOOL accepted = NO;
    dispatch_sync(self.queue, ^{
        if (self.modules[module] == nil) return;
        self.modules[module] = @(enabled);
        accepted = YES;
    });

    if (accepted) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter]
                postNotificationName:kMCPELogDidChangeNotification
                              object:self];
        });
    }
    return accepted;
}

- (NSString *)detectCommandInVisiblePayload:(NSData *)payload {
    if (payload.length == 0) return nil;

    // Não presume que todo pacote é texto: só tenta UTF-8 estrito.
    NSString *text = [[NSString alloc] initWithData:payload
                                           encoding:NSUTF8StringEncoding];
    if (text.length == 0) return nil;

    // Aceita o marcador em uma mensagem que também contenha "/tell <destino>".
    // Só reconhece comandos explícitos activate:<módulo> / deactivate:<módulo>.
    NSRegularExpression *regex =
        [NSRegularExpression regularExpressionWithPattern:
         @"(?:^|[^A-Za-z0-9_])(activate|deactivate):(fps|coords|keystrokes|packet_monitor)(?=$|[^A-Za-z0-9_])"
                                                    options:NSRegularExpressionCaseInsensitive
                                                      error:nil];

    NSTextCheckingResult *match =
        [regex firstMatchInString:text
                          options:0
                            range:NSMakeRange(0, text.length)];

    if (!match || match.numberOfRanges < 3) return nil;

    NSString *action = [[text substringWithRange:[match rangeAtIndex:1]] lowercaseString];
    NSString *module = [[text substringWithRange:[match rangeAtIndex:2]] lowercaseString];

    return [NSString stringWithFormat:@"%@:%@", action, module];
}

- (BOOL)processVisiblePayload:(NSData *)payload result:(NSString **)result {
    NSString *command = [self detectCommandInVisiblePayload:payload];
    if (result) *result = command;
    if (command.length == 0) return NO;

    NSArray<NSString *> *parts = [command componentsSeparatedByString:@":"];
    if (parts.count != 2) return NO;

    NSString *action = parts[0];
    NSString *module = parts[1];

    if (![action isEqualToString:@"activate"] &&
        ![action isEqualToString:@"deactivate"]) {
        return NO;
    }

    return [self setModule:module
                   enabled:[action isEqualToString:@"activate"]];
}

@end

#pragma mark - Packet Logger

@interface MCPEPacketLogger : NSObject
@property(nonatomic, strong) NSMutableArray<MCPEPacketLogEntry *> *entries;
@property(nonatomic, strong) dispatch_queue_t queue;
+ (instancetype)shared;
- (void)addPayload:(NSData *)payload direction:(NSString *)direction summary:(NSString *)summary;
- (NSArray<MCPEPacketLogEntry *> *)allEntries;
- (void)clear;
@end

@implementation MCPEPacketLogger

+ (instancetype)shared {
    static MCPEPacketLogger *logger;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logger = [MCPEPacketLogger new];
    });
    return logger;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _entries = [NSMutableArray array];
        _queue = dispatch_queue_create("com.example.mcpeproxy.packetlog", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (NSString *)hexStringForData:(NSData *)data {
    const uint8_t *bytes = data.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 3];
    for (NSUInteger i = 0; i < data.length; i++) {
        [hex appendFormat:@"%02X%@", bytes[i], (i + 1) % 16 == 0 ? @"\n" : @" "];
    }
    return hex;
}

- (void)addPayload:(NSData *)payload direction:(NSString *)direction summary:(NSString *)summary {
    if (![payload isKindOfClass:NSData.class]) return;

    MCPEPacketLogEntry *entry = [MCPEPacketLogEntry new];
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.dateFormat = @"HH:mm:ss.SSS";
    entry.timestamp = [formatter stringFromDate:[NSDate date]];
    entry.direction = direction ?: @"UNKNOWN";
    entry.summary = summary ?: @"Payload observado";
    entry.byteCount = payload.length;
    entry.hex = [self hexStringForData:payload];

    dispatch_async(self.queue, ^{
        [self.entries insertObject:entry atIndex:0];
        if (self.entries.count > kMaximumLogEntries) {
            [self.entries removeLastObject];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter]
                postNotificationName:kMCPELogDidChangeNotification
                              object:self];
        });
    });
}

- (NSArray<MCPEPacketLogEntry *> *)allEntries {
    __block NSArray *snapshot;
    dispatch_sync(self.queue, ^{
        snapshot = [self.entries copy];
    });
    return snapshot;
}

- (void)clear {
    dispatch_async(self.queue, ^{
        [self.entries removeAllObjects];
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter]
                postNotificationName:kMCPELogDidChangeNotification
                              object:self];
        });
    });
}

@end

#pragma mark - VPN Manager

@interface MCPEVPNController : NSObject
@property(nonatomic, strong) NETunnelProviderManager *manager;
- (void)configureHost:(NSString *)host
                 port:(NSNumber *)port
          gameServerIP:(NSString *)gameIP
           completion:(void (^)(NSError * _Nullable error))completion;
- (void)start:(void (^)(NSError * _Nullable error))completion;
- (void)stop;
@end

@implementation MCPEVPNController

- (void)loadManager:(void (^)(NETunnelProviderManager * _Nullable manager,
                              NSError * _Nullable error))completion {
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:
     ^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        if (error) {
            completion(nil, error);
            return;
        }
        NETunnelProviderManager *found = managers.firstObject;
        if (!found) found = [NETunnelProviderManager new];
        self.manager = found;
        completion(found, nil);
    }];
}

- (void)configureHost:(NSString *)host
                 port:(NSNumber *)port
          gameServerIP:(NSString *)gameIP
           completion:(void (^)(NSError *))completion {
    if (host.length == 0 || port.integerValue < 1 || port.integerValue > 65535) {
        completion([NSError errorWithDomain:@"MCPEProxy"
                                       code:10
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       @"Informe host e porta válidos do gateway."}]);
        return;
    }

    struct in_addr address;
    if (inet_pton(AF_INET, gameIP.UTF8String, &address) != 1) {
        completion([NSError errorWithDomain:@"MCPEProxy"
                                       code:11
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       @"O endereço do servidor Minecraft deve ser IPv4 literal."}]);
        return;
    }

    [self loadManager:^(NETunnelProviderManager *manager, NSError *error) {
        if (error || !manager) {
            completion(error ?: [NSError errorWithDomain:@"MCPEProxy"
                                                     code:12
                                                 userInfo:@{NSLocalizedDescriptionKey:
                                                     @"Não foi possível carregar a configuração VPN."}]);
            return;
        }

        NETunnelProviderProtocol *provider = [NETunnelProviderProtocol new];
        provider.providerBundleIdentifier = kPacketTunnelBundleIdentifier;
        provider.serverAddress = host;
        provider.providerConfiguration = @{
            @"remoteHost": host,
            @"remotePort": port,
            @"gameServerIPv4": gameIP
        };

        manager.protocolConfiguration = provider;
        manager.localizedDescription = @"MCPE Proxy";
        manager.enabled = YES;

        [manager saveToPreferencesWithCompletionHandler:^(NSError *saveError) {
            if (saveError) {
                completion(saveError);
                return;
            }
            [manager loadFromPreferencesWithCompletionHandler:^(NSError *loadError) {
                completion(loadError);
            }];
        }];
    }];
}

- (void)start:(void (^)(NSError *))completion {
    [self loadManager:^(NETunnelProviderManager *manager, NSError *error) {
        if (error || !manager) {
            completion(error ?: [NSError errorWithDomain:@"MCPEProxy"
                                                     code:13
                                                 userInfo:@{NSLocalizedDescriptionKey:
                                                     @"Configuração VPN não encontrada."}]);
            return;
        }

        NSError *startError = nil;
        BOOL started = [manager.connection startVPNTunnelAndReturnError:&startError];
        if (!started) {
            completion(startError ?: [NSError errorWithDomain:@"MCPEProxy"
                                                          code:14
                                                      userInfo:@{NSLocalizedDescriptionKey:
                                                          @"O iOS não iniciou o Packet Tunnel."}]);
            return;
        }
        completion(nil);
    }];
}

- (void)stop {
    [self.manager.connection stopVPNTunnel];
}

@end

#pragma mark - Main View Controller

@interface MCPEProxyViewController : UIViewController
<UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate>
@property(nonatomic, strong) MCPECommandEngine *engine;
@property(nonatomic, strong) MCPEVPNController *vpn;
@property(nonatomic, strong) UITableView *tableView;
@property(nonatomic, strong) UILabel *statusLabel;
@property(nonatomic, strong) UITextField *hostField;
@property(nonatomic, strong) UITextField *portField;
@property(nonatomic, strong) UITextField *gameIPField;
@property(nonatomic, strong) NSArray<NSString *> *moduleIDs;
@property(nonatomic, strong) NSArray<NSString *> *moduleTitles;
@end

@implementation MCPEProxyViewController

- (void)viewDidLoad {
    [super viewDidLoad];

    self.title = @"MCPE Proxy";
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.engine = [MCPECommandEngine new];
    self.vpn = [MCPEVPNController new];

    self.moduleIDs = @[@"fps", @"coords", @"keystrokes", @"packet_monitor"];
    self.moduleTitles = @[@"FPS Display", @"Coordinates", @"Keystrokes", @"Packet Monitor"];

    [self buildInterface];

    [[NSNotificationCenter defaultCenter]
        addObserver:self
           selector:@selector(refreshUI)
               name:kMCPELogDidChangeNotification
             object:nil];

    [self refreshUI];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (UITextField *)fieldWithPlaceholder:(NSString *)placeholder keyboard:(UIKeyboardType)keyboard {
    UITextField *field = [UITextField new];
    field.translatesAutoresizingMaskIntoConstraints = NO;
    field.placeholder = placeholder;
    field.borderStyle = UITextBorderStyleRoundedRect;
    field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    field.autocorrectionType = UITextAutocorrectionTypeNo;
    field.keyboardType = keyboard;
    field.clearButtonMode = UITextFieldViewModeWhileEditing;
    field.delegate = self;
    return field;
}

- (UIButton *)button:(NSString *)title action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    [button setTitle:title forState:UIControlStateNormal];
    button.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    button.backgroundColor = [UIColor secondarySystemBackgroundColor];
    button.layer.cornerRadius = 9;
    button.contentEdgeInsets = UIEdgeInsetsMake(10, 12, 10, 12);
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)buildInterface {
    UIScrollView *scroll = [UIScrollView new];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    [scroll addSubview:stack];

    UILabel *heading = [UILabel new];
    heading.text = @"MCPE Proxy Client";
    heading.font = [UIFont boldSystemFontOfSize:26];
    [stack addArrangedSubview:heading];

    self.statusLabel = [UILabel new];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.font = [UIFont systemFontOfSize:13];
    self.statusLabel.textColor = UIColor.secondaryLabelColor;
    self.statusLabel.text = @"VPN: não conectado";
    [stack addArrangedSubview:self.statusLabel];

    UILabel *gatewayTitle = [UILabel new];
    gatewayTitle.text = @"Gateway remoto";
    gatewayTitle.font = [UIFont boldSystemFontOfSize:18];
    [stack addArrangedSubview:gatewayTitle];

    self.hostField = [self fieldWithPlaceholder:@"Host/IP do gateway" keyboard:UIKeyboardTypeURL];
    self.portField = [self fieldWithPlaceholder:@"Porta UDP" keyboard:UIKeyboardTypeNumberPad];
    self.gameIPField = [self fieldWithPlaceholder:@"IPv4 do servidor Minecraft" keyboard:UIKeyboardTypeNumbersAndPunctuation];

    [stack addArrangedSubview:self.hostField];
    [stack addArrangedSubview:self.portField];
    [stack addArrangedSubview:self.gameIPField];

    UIStackView *vpnButtons = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self button:@"Salvar gateway" action:@selector(saveGateway)],
        [self button:@"Conectar" action:@selector(connectVPN)],
        [self button:@"Desconectar" action:@selector(disconnectVPN)]
    ]];
    vpnButtons.axis = UILayoutConstraintAxisHorizontal;
    vpnButtons.spacing = 8;
    vpnButtons.distribution = UIStackViewDistributionFillEqually;
    [stack addArrangedSubview:vpnButtons];

    UILabel *modulesTitle = [UILabel new];
    modulesTitle.text = @"Módulos";
    modulesTitle.font = [UIFont boldSystemFontOfSize:18];
    [stack addArrangedSubview:modulesTitle];

    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.scrollEnabled = NO;
    [stack addArrangedSubview:self.tableView];

    UILabel *packetTitle = [UILabel new];
    packetTitle.text = @"Pacotes observados";
    packetTitle.font = [UIFont boldSystemFontOfSize:18];
    [stack addArrangedSubview:packetTitle];

    UIButton *clear = [self button:@"Limpar registro" action:@selector(clearLog)];
    [stack addArrangedSubview:clear];

    UILabel *disclaimer = [UILabel new];
    disclaimer.numberOfLines = 0;
    disclaimer.font = [UIFont systemFontOfSize:12];
    disclaimer.textColor = UIColor.tertiaryLabelColor;
    disclaimer.text =
      @"O app ainda não recebe automaticamente pacotes do jogo. "
       "A extensão Packet Tunnel é um target separado e exige entitlement Apple. "
       "Comandos só são detectados quando o payload chega legível em UTF-8.";
    [stack addArrangedSubview:disclaimer];

    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:16],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-16],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-20],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-32],
        [self.tableView.heightAnchor constraintEqualToConstant:220]
    ]];
}

- (void)refreshUI {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.tableView reloadData];

        NEVPNStatus status = self.vpn.manager.connection.status;
        NSString *statusText = @"desconectado";
        switch (status) {
            case NEVPNStatusConnecting: statusText = @"conectando"; break;
            case NEVPNStatusConnected: statusText = @"conectado"; break;
            case NEVPNStatusReasserting: statusText = @"reconectando"; break;
            case NEVPNStatusDisconnecting: statusText = @"desconectando"; break;
            case NEVPNStatusDisconnected: statusText = @"desconectado"; break;
            case NEVPNStatusInvalid: statusText = @"não configurado"; break;
        }

        self.statusLabel.text = [NSString stringWithFormat:
            @"VPN: %@\nRegistros: %lu",
            statusText,
            (unsigned long)[[MCPEPacketLogger shared] allEntries].count];
    });
}

- (void)saveGateway {
    [self.view endEditing:YES];

    NSString *host = self.hostField.text ?: @"";
    NSNumber *port = @((self.portField.text ?: @"").integerValue);
    NSString *gameIP = self.gameIPField.text ?: @"";

    [self.vpn configureHost:host port:port gameServerIP:gameIP completion:^(NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self showMessage:error
                ? (error.localizedDescription ?: @"Erro ao salvar as preferências VPN.")
                : @"Preferências VPN salvas no iOS."];        
        });
    }];
}

- (void)connectVPN {
    [self.view endEditing:YES];
    [self.vpn start:^(NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error) {
                [self showMessage:@"Não foi possível conectar" message:error.localizedDescription];
            } else {
                [self showMessage:@"Solicitação enviada"
                          message:@"O iOS recebeu a solicitação para iniciar o Packet Tunnel. Verifique o estado da VPN."];
            }
            [self refreshUI];
        });
    }];
}

- (void)disconnectVPN {
    [self.vpn stop];
    [self refreshUI];
}

- (void)clearLog {
    [[MCPEPacketLogger shared] clear];
}

- (void)showMessage:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK"
                                              style:UIAlertActionStyleDefault
                                            handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

#pragma mark UITableView

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 2;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return self.moduleIDs.count;
    return MIN([[MCPEPacketLogger shared] allEntries].count, 8);
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return section == 0 ? @"Estado dos módulos" : @"Últimos registros";
}

- (UITableViewCell *)tableView:(UITableView *)tableView
         cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString * const moduleID = @"ModuleCell";
    static NSString * const packetID = @"PacketCell";

    if (indexPath.section == 0) {
        UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:moduleID];
        if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                                reuseIdentifier:moduleID];

        NSString *module = self.moduleIDs[indexPath.row];
        cell.textLabel.text = self.moduleTitles[indexPath.row];
        cell.detailTextLabel.text = [self.engine isModuleEnabled:module] ? @"ATIVO" : @"INATIVO";
        cell.detailTextLabel.textColor = [self.engine isModuleEnabled:module]
            ? UIColor.systemGreenColor : UIColor.secondaryLabelColor;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        return cell;
    }

    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:packetID];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                            reuseIdentifier:packetID];

    NSArray<MCPEPacketLogEntry *> *entries = [[MCPEPacketLogger shared] allEntries];
    MCPEPacketLogEntry *entry = entries[indexPath.row];
    cell.textLabel.text = [NSString stringWithFormat:@"%@  %@  (%lu bytes)",
                           entry.timestamp, entry.direction, (unsigned long)entry.byteCount];
    cell.detailTextLabel.text = entry.summary;
    cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];

    if (indexPath.section == 0) {
        NSString *module = self.moduleIDs[indexPath.row];
        BOOL next = ![self.engine isModuleEnabled:module];
        [self.engine setModule:module enabled:next];
        [tableView reloadSections:[NSIndexSet indexSetWithIndex:0]
                 withRowAnimation:UITableViewRowAnimationAutomatic];
        return;
    }

    NSArray<MCPEPacketLogEntry *> *entries = [[MCPEPacketLogger shared] allEntries];
    if (indexPath.row >= entries.count) return;
    MCPEPacketLogEntry *entry = entries[indexPath.row];

    UIViewController *detail = [UIViewController new];
    detail.title = @"Detalhes do registro";
    detail.view.backgroundColor = UIColor.systemBackgroundColor;

    UITextView *textView = [UITextView new];
    textView.translatesAutoresizingMaskIntoConstraints = NO;
    textView.editable = NO;
    textView.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    textView.text = [NSString stringWithFormat:
        @"Horário: %@\nDireção: %@\nTamanho: %lu bytes\nResumo: %@\n\nHEX:\n%@",
        entry.timestamp, entry.direction, (unsigned long)entry.byteCount,
        entry.summary, entry.hex ?: @"(vazio)"];
    [detail.view addSubview:textView];

    [NSLayoutConstraint activateConstraints:@[
        [textView.topAnchor constraintEqualToAnchor:detail.view.safeAreaLayoutGuide.topAnchor],
        [textView.leadingAnchor constraintEqualToAnchor:detail.view.leadingAnchor constant:12],
        [textView.trailingAnchor constraintEqualToAnchor:detail.view.trailingAnchor constant:-12],
        [textView.bottomAnchor constraintEqualToAnchor:detail.view.bottomAnchor]
    ]];

    [self.navigationController pushViewController:detail animated:YES];
}

#pragma mark - Integration Entry Point

// Ponto de integração para um componente de captura autorizado.
// IMPORTANTE: esta função não é chamada automaticamente por este app.
// Um Packet Tunnel real precisa de um canal IPC/armazenamento compartilhado
// devidamente configurado para entregar metadados ou payloads ao app.
- (void)ingestObservedPayload:(NSData *)payload direction:(NSString *)direction {
    if (payload.length == 0) return;

    NSString *command = nil;
    BOOL applied = [self.engine processVisiblePayload:payload result:&command];

    NSString *summary = applied
        ? [NSString stringWithFormat:@"Comando reconhecido: %@", command]
        : @"Payload recebido; comando não reconhecido em UTF-8";

    [[MCPEPacketLogger shared] addPayload:payload
                                direction:direction ?: @"UNKNOWN"
                                  summary:summary];
}

- (void)showMessage:(NSString *)message {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:@"MCPEProxy"
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];

    [alert addAction:
        [UIAlertAction actionWithTitle:@"OK"
                                 style:UIAlertActionStyleDefault
                               handler:nil]];

    [self presentViewController:alert animated:YES completion:nil];
}

@end

#pragma mark - App Delegate

@interface MCPEProxyAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation MCPEProxyAppDelegate

- (BOOL)application:(UIApplication *)application
 didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];

    MCPEProxyViewController *root = [MCPEProxyViewController new];
    UINavigationController *navigation =
        [[UINavigationController alloc] initWithRootViewController:root];

    self.window.rootViewController = navigation;
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
                                  NSStringFromClass(MCPEProxyAppDelegate.class));
    }
}
