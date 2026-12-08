//
//  self.swift
//  Minimuxer
//
//  Created by Magesh K on 4/7/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
import Combine
import ZIPFoundation
internal import DeviceGatewayAPI
internal import MinimuxerCommon

private enum MinimuxerStatus{
    case started, inprogress, stopped
}

final internal class MinimuxerImpl: MinimuxerAPI {
    public let statusSubject = PassthroughSubject<Result<Bool, MinimuxerError>, Never>()
    public var statusPublisher: AnyPublisher<Result<Bool, MinimuxerError>, Never> {
        statusSubject.eraseToAnyPublisher()
    }

    let deviceProvider: DeviceProvider
    var gateway: any DeviceGatewayAPI {
        deviceProvider.gateway
    }
    let network: NetworkObserverService
    let emproxy: any EMProxyAPI
    let wirelessPair: any WirelessPairAPI
    let mounter: Mounter
    let proxyServer: UsbmuxdProxyServer
    let endpoint: DeviceEndpoint
    let connectionManager: DeviceConnectionManager
    let heartbeat: HeartbeatService
    
    var activeProtocol: PairingProtocol {
        gateway.pairingFileType
    }

    init(
        deviceProvider: DeviceProvider,
        network: NetworkObserverService,
        emproxy: any EMProxyAPI,
        wirelessPair: any WirelessPairAPI,
        mounter: Mounter,
        proxyServer: UsbmuxdProxyServer,
        endpoint: DeviceEndpoint,
        connectionManager: DeviceConnectionManager,
        heartbeat: HeartbeatService
    ) {
        self.deviceProvider = deviceProvider
        self.network = network
        self.emproxy = emproxy
        self.wirelessPair = wirelessPair
        self.mounter = mounter
        self.proxyServer = proxyServer
        self.endpoint = endpoint
        self.connectionManager = connectionManager
        self.heartbeat = heartbeat

        self.network.onNetworkChanged = { [weak self] in
            guard let self = self else { return }
            let readyResult = await self.isReady()
            debugLog("[minimuxer] [net] publishing status update to subscribers")
            self.statusSubject.send(readyResult)
        }
    }

    private actor State {
        var status: MinimuxerStatus = .stopped
        var mountTask: Task<Bool, Error>? = nil
        var lastDocsPath: String? = nil
        var preferredProtocol: PairingProtocol? = nil
        
        func with<T>(_ body: (isolated State) throws -> T) rethrows -> T {
            try body(self)
        }
    }
    private let state = State()
    
    var pairingFileType: PairingProtocol { self.gateway.pairingFileType }
    
    var isLoggingEnabled: Bool { MinimuxerLogging.isLoggingEnabled }
    
    var isPairingFileLoaded: Bool {
        return pairingFileType != .unknown
    }


    func describeError(_ error: MinimuxerError) -> String {
        return error.description
    }
    
    func getConnectionMode() async -> DeviceConnectionMode {
        await self.connectionManager.getPreferredConnectionMode()
    }
    
    func bindConnectionConfig(_ binding: ConnectionConfigBinding) async {
        await self.connectionManager.bindConnectionConfig(binding)
        await self.network.refreshEndpoint()
    }
    
    func isReady(withNetworkCheck: Bool, withDDIMountCheck: Bool) async -> Result<Bool, MinimuxerError> {
        if !isPairingFileLoaded {
            debugLog("[minimuxer] minimuxer not ready: pairing file not loaded")
            return .failure(.pairingNotLoaded("No valid pairing file has been loaded"))
        }

        let currentStatus = await state.with { $0.status }
        if currentStatus != .started {
            debugLog("[minimuxer] minimuxer not ready: minimuxer has not been started")
            return .failure(.notStarted("Minimuxer has not been started"))
        }

        // check connection status first
        if withNetworkCheck && !(
            self.network.isWifiSatisfied   /* ||
            self.network.isWiredSatisfied     ||
            self.network.isUsbSatisfied       ||
            self.network.isBridgeSatisfied */
        ){
            debugLog("[minimuxer] minimuxer not ready: no network connection")
            return .failure(.noConnection("No wifi interface satisfied"))
        }

        // check connection mode
        let connectionMode = await getConnectionMode()
        let net = self.network

        switch connectionMode {
            case .notConfigured:
                return .failure(connectionNotConfiguredError())
            
            case .localVPN:
                let uTunPresent = net.isUTunAvailable
                if !uTunPresent {
                    // NVD Sideload 1.0 build 13: khong co utun — dung
                    // endpoint hien tai (vd peer Wi-Fi tu build 12) neu
                    // no tra loi lockdownd; chi bao loi khi khong co
                    // duong nao toi duoc may. Truoc day chet ngay o day
                    // du endpoint Wi-Fi van dung duoc, nen duong cai
                    // khong bao gio thu duoc Wi-Fi khi VPN tat.
                    var wifiUsable = false
                    if let ip = try? await self.endpoint.ip() {
                        wifiUsable = testDeviceConnection(ifaddr: ip)
                    }
                    // NVD 1.0 build 14: endpoint co the cu (refresh nen
                    // chi chay khi interface doi) — thu thang peer
                    // Wi-Fi (en0) tai day truoc khi ket luan khong co
                    // duong nao toi duoc may.
                    // "needs proper testing"
                    if !wifiUsable, let freshWifi = wifiPeerIpFresh(), let wifiIp = await tryWifiPeerDirectly(ip: freshWifi, excluding: nil) {
                        debugLog("[minimuxer] minimuxer ready via direct Wi-Fi peer \(wifiIp) without utun")
                        wifiUsable = true
                    }
                    if !wifiUsable {
                        let tried = await triedPeersSummary(wifiIp: wifiPeerIpFresh())
                        debugLog("[minimuxer] minimuxer not ready: no utun interface and no usable Wi-Fi endpoint; tried: \(tried)")
                        return .failure(.noVPN("Không thấy kết nối VPN (không có giao diện utun) và cũng không tới được máy qua Wi-Fi (đã thử: \(tried)). Bật LocalDevVPN rồi thử lại, hoặc bật đồng bộ qua Wi-Fi cho máy này (cắm cáp vào máy tính, mở Finder rồi bật đồng bộ qua Wi-Fi)."))
                    }
                    debugLog("[minimuxer] minimuxer ready via Wi-Fi endpoint without utun")
                    // Co endpoint Wi-Fi dung duoc: bo qua yeu cau utun,
                    // kiem tra endpoint/UDID nhu thuong o duoi.
                }

                // check iKEv2 too if in lockdown mode and ios >= 26.4
                // (chi khi co utun — khong co utun ma di Wi-Fi thi
                // khong doi hoi ipsec).
                if uTunPresent, self.gateway.pairingFileType != .rppairing && !net.isIKEv2IPSecAvailable {
                    if #available(iOS 26.4, *) {
                        debugLog("[minimuxer] minimuxer not ready: no ipsec interface (required for lockdown on iOS 26.4+)")
                        return .failure(.invalidVPN("utun is present but no ipsec/IKEv2 interface found — LocalDevVPN may not support the lockdown protocol on iOS 26.4+"))
                    }
                }

            case .remoteServer:
                break
        }

        // check if pairing file is loaded
        let pairingType = pairingFileType
        if pairingType == .unknown {
            debugLog("[minimuxer] minimuxer not ready: no valid pairing file loaded")
            return .failure(.pairingNotLoaded("No valid pairing file has been loaded in Minimuxer"))
        }

        // then check if device is ready
        var deviceIp: String
        do {
            deviceIp = try await self.endpoint.ip()
        } catch {
            switch connectionMode {
                case .localVPN:
                    // NVD 1.0 build 14: endpoint chua duoc dat (peer VPN
                    // chet + refresh nen co the cu — refresh nen chi chay
                    // khi interface doi). Refresh ep de do lai toan bo
                    // peer, roi thu thang peer Wi-Fi (en0) truoc khi bao
                    // loi: nhanh utun-co truoc day chet luon o day ma
                    // khong thu Wi-Fi, dung truong hop may test 8/12
                    // (tunnel len, peer 10.7.0.1 khong toi duoc).
                    // "needs proper testing"
                    await self.network.refreshEndpoint(force: true)
                    if let ip = try? await self.endpoint.ip(), testDeviceConnection(ifaddr: ip) {
                        debugLog("[minimuxer] minimuxer ready after forced endpoint refresh: \(ip)")
                        deviceIp = ip
                    } else if let freshWifi = wifiPeerIpFresh(), let wifiIp = await tryWifiPeerDirectly(ip: freshWifi, excluding: nil) {
                        debugLog("[minimuxer] minimuxer ready via direct Wi-Fi peer \(wifiIp) after VPN peer failed")
                        deviceIp = wifiIp
                    } else {
                        let tried = await triedPeersSummary(wifiIp: wifiPeerIpFresh())
                        debugLog("[minimuxer] minimuxer not ready: tunnel peer IP not available despite tunnel iface being present (\(error.localizedDescription)); tried: \(tried)")
                        return .failure(.noDevice("Không tới được máy. Đã thử: \(tried) — đều không trả lời lockdownd. Bật đồng bộ qua Wi-Fi cho máy này (cắm cáp vào máy tính, mở Finder rồi bật đồng bộ qua Wi-Fi), mở LocalDevVPN rồi thử lại."))
                    }
                case .remoteServer:
                    debugLog("[minimuxer] minimuxer not ready: remote endpoint IP is not configured or reachable")
                    return .failure(.noDevice("Remote endpoint IP is not configured or reachable. Cause: \(error.localizedDescription)"))
                case .notConfigured:
                    return .failure(connectionNotConfiguredError())
            }
        }
        
        var peerReachable = testDeviceConnection(ifaddr: deviceIp)
        if !peerReachable {
            switch connectionMode {
                case .localVPN:
                    // NVD 1.0 build 14: endpoint co nhung cong khong tra
                    // loi — thu thang peer Wi-Fi truoc khi bao loi, nhu
                    // nhanh endpoint nil o tren.
                    if let freshWifi = wifiPeerIpFresh(), freshWifi != deviceIp,
                       let wifiIp = await tryWifiPeerDirectly(ip: freshWifi, excluding: deviceIp) {
                        debugLog("[minimuxer] minimuxer ready via direct Wi-Fi peer \(wifiIp) after tunnel peer \(deviceIp) failed")
                        deviceIp = wifiIp
                        peerReachable = true
                    } else {
                        let tried = await triedPeersSummary(wifiIp: wifiPeerIpFresh())
                        debugLog("[minimuxer] minimuxer not ready: failed to connect to tunnel peer IP; tried: \(tried)")
                        return .failure(.invalidVPN("Biết địa chỉ máy (\(deviceIp)) nhưng không kết nối được cổng trên máy. Đã thử: \(tried) — đều không trả lời lockdownd. Kiểm tra máy có cùng mạng Wi-Fi và đã bật đồng bộ qua Wi-Fi chưa, rồi thử lại"))
                    }
                case .remoteServer:
                    debugLog("[minimuxer] minimuxer not ready: failed to connect to remote endpoint IP \(deviceIp)")
                    return .failure(.notReachable("Remote endpoint \(deviceIp) is configured, but TCP port poll failed — target device is unreachable"))
                case .notConfigured:
                    return .failure(connectionNotConfiguredError())
            }
        }

        let deviceUDID: String
        do {
            deviceUDID = try await fetchUDID()
        } catch {
            return .failure(error)
        }

        verboseLog(
            "minimuxer status (.\(activeProtocol)): " +
            "deviceUDID=\(deviceUDID) " +
            "started=\(self.proxyServer.isListening) "
        )

        if self.gateway.requiresUsbmuxd && !self.proxyServer.isListening {
            return .failure(.muxerNotListening("Usbmuxd fake server is not listening"))
        }

        if withDDIMountCheck {
            do {
                let isMounted = try await isDDIMounted()
                verboseLog("minimuxer status (.\(activeProtocol)): dmg=\(isMounted) started=\(self.proxyServer.isListening)")
                return .success(isMounted)
            } catch {
                return .failure(error)
            }
        }

        return .success(true)
    } 

    private func runWithChecks<T: Sendable>(_ context: String, catchAll: @escaping (String) -> MinimuxerError, action: @escaping @Sendable () async throws -> T) async throws(MinimuxerError) -> T {
        do {
            return try await matchingPriority {
                try await action()
            }
        } catch let err as DeviceGatewayError {
            throw err.asMinimuxerError(protocol: activeProtocol, catchAll: catchAll)
        } catch {
            throw (error as? MinimuxerError) ?? catchAll("\(error)")
        }
    }

    func setLogging(_ enabled: Bool) {
        MinimuxerLogging.setLogging(enabled)
        self.gateway.setLogging(enabled)
    }

    public var deviceProbeTimeout: Int {
        self.connectionManager.deviceProbeTimeout
    }

    func setDeviceProbeTimeout(_ timeoutMs: Int) {
        self.connectionManager.deviceProbeTimeout = timeoutMs
    }
    
    private func retargetUsbmuxdAddr() {
        verboseLog("[minimuxer] unsetenv(USBMUXD_SOCKET_ADDRESS)")
        unsetenv(MinimuxerConstants.usbmuxdEnvKey)
        verboseLog("[minimuxer] setenv(USBMUXD_SOCKET_ADDRESS, \(MinimuxerConstants.usbmuxdSocket))")
        setenv(MinimuxerConstants.usbmuxdEnvKey, MinimuxerConstants.usbmuxdSocket, 1)
        let value = String(cString: getenv(MinimuxerConstants.usbmuxdEnvKey))
        verboseLog("[minimuxer] getenv(USBMUXD_SOCKET_ADDRESS) = \(value)")
    }
    
    private func connectionNotConfiguredError() -> MinimuxerError{
        let modes: [DeviceConnectionMode] = [.localVPN, .remoteServer]
        debugLog("[minimuxer] minimuxer not ready: connection mode not configured. Supported modes: \(modes)")
        return MinimuxerError.connectionModeNotConfigured("Connection mode not configured. Supported modes: \(modes)")
    }
    
    
    private func restartMuxerServer() async throws(MinimuxerError) {
        guard self.gateway.requiresUsbmuxd else { return }
        guard let pairingDict = self.gateway.pairingDataDict else {
            debugLog("[minimuxer] ERROR: Pairing DICT missing...ignoring restart MuxerServer")
            throw MinimuxerError.pairingNotLoaded("Pairing dictionary is missing in gateway")
        }
        verboseLog("[minimuxer] loaded pairing file keys: \(pairingDict.keys)")

        guard let deviceUDID = pairingDict["UDID"] as? String else {
            debugLog("[minimuxer] ERROR: Pairing file missing UDID")
            throw MinimuxerError.invalidPairing(protocol: activeProtocol, reason: "Pairing file is missing UDID value")
        }

        // restart muxer
        await self.proxyServer.stop()
        do {
            try await self.proxyServer.start(udid: deviceUDID)
        } catch {
            throw (error as? MinimuxerError) ?? MinimuxerError.connect("\(error)")
        }
    }
    
    
    
    func start(pairingFile: String, mountPath: String, preferred: PairingProtocol?) async throws(MinimuxerError) {
        let connectionMode = await getConnectionMode()
        if DeviceConnectionMode.notConfigured == connectionMode {
            throw connectionNotConfiguredError()
        }
        await self.network.start()

        // actor serialization scope
        await state.with{
            $0.status = .inprogress     // mark inprogress
            $0.lastDocsPath = mountPath // record the mountPath
            $0.preferredProtocol = preferred
        }
        // let idevice initialize its state
        try await runWithChecks("while starting gateway", catchAll: { .invalidPairing(protocol: self.activeProtocol, reason: $0) }) {
            try await self.gateway.start(pairingFileContent: pairingFile, preferred: preferred)
        }
        if self.gateway.requiresUsbmuxd {
            // retarget usbmuxd to our fake usbmuxd server (over network)
            retargetUsbmuxdAddr()
            // start our fake usbmuxd server for clients if required
            try await restartMuxerServer()
        }
        
        // mark ready!
        await state.with{
            $0.status = .started
        }
    }

    func stop() async throws(MinimuxerError) {
        // actor serialization scope
        let oldTask = await state.with { state -> Task<Bool, Error>? in
            state.status = .inprogress  // mark inprogress
            let task = state.mountTask
            task?.cancel()              // cancel the task
            state.mountTask = nil
            return task
        }
        _ = await oldTask?.result       // await cancelled mount task completion
        if self.gateway.requiresUsbmuxd {
            await self.proxyServer.stop()
        }
        try await runWithChecks("while stopping gateway", catchAll: MinimuxerError.close) {
            try await self.gateway.stop()
        }
        // mark ready!
        await state.with {
            $0.status = .stopped
        }
    }
    
    private func restartWith(pairingFile: String, op: String) async throws(MinimuxerError) {
        let (mountPath, preferred) = await state.with { ($0.lastDocsPath, $0.preferredProtocol) }
        guard let mountPath else {
            let activeProtocol = self.gateway.pairingFileType
            throw MinimuxerError.mount(protocol: activeProtocol, reason: "start() should be invoked before requesting \(op). cause: lastDocsPath is nil")
        }
        try await stop()
        try await start(pairingFile: pairingFile, mountPath: mountPath, preferred: preferred)
    }

    func restart() async throws(MinimuxerError) {
        verboseLog("[minimuxer] Restarting services...")
        let activeProtocol = self.gateway.pairingFileType
        guard let pairingData = self.gateway.pairingFileData,
              let pairingFile = String(data: pairingData, encoding: .utf8) else
        {
            debugLog("[minimuxer] restart: no existing pairing file — cannot restart")
            throw MinimuxerError.invalidPairing(protocol: activeProtocol, reason: "No existing pairing file found in gateway during restart")
        }
        try await restartWith(pairingFile: pairingFile, op: "restart")
        await self.network.refreshEndpoint()
    }

    func reinitializePairingData(pairingFile: String) async throws(MinimuxerError) {
        verboseLog("[minimuxer] Reinitializing with new pairing file...")
        try await restartWith(pairingFile: pairingFile, op: "reinitializePairingData")
    }
  
    // NVD 1.0 build 14: dia chi Wi-Fi (en0) cua chinh may, quet moi
    // tai diem loi — khong dung gia tri da luu cua refresh nen (co the
    // cu, hoac nil vi refresh chi do Wi-Fi khi derived + override deu
    // chet). Chi lay dia chi unicast thuong, bo link-local 169.254.
    private func wifiPeerIpFresh() -> String? {
        let ip = self.network.activeInterfaces.first(where: { $0.name == "en0" })?.ip ?? ""
        guard !ip.isEmpty, !ip.hasPrefix("169.254."), ip != "10.7.0.1" else { return nil }
        return ip
    }

    // NVD 1.0 build 14: thu thang peer Wi-Fi tai diem loi. Probe truc
    // tiep cong lockdownd cua dia chi en0; toi duoc thi dat endpoint
    // qua Wi-Fi va bao proxy biet may da gan, de duong cai tiep tuc
    // ma khong can VPN. "needs proper testing"
    private func tryWifiPeerDirectly(ip: String, excluding failedIp: String?) async -> String? {
        guard ip != failedIp else { return nil }
        let ok = testDeviceConnection(ifaddr: ip)
        debugLog("[minimuxer] Wi-Fi peer direct attempt \(ip) -> \(ok ? "reachable" : "unreachable")")
        guard ok else { return nil }
        let changed = await self.endpoint.update(ip)
        if changed {
            self.proxyServer.notifyDeviceAttached(tunnelPeerIp: ip)
        }
        return ip
    }

    // NVD 1.0 build 14: tom tat ngan cac peer da thu, de loi tieng
    // Viet neu ro da thu nhung duong nao thay vi chi noi chung
    // "khong thay may".
    private func triedPeersSummary(wifiIp: String?) async -> String {
        let overrideIp = await self.connectionManager.overridePeerIp
        let derivedIp = await self.connectionManager.derivedPeerIp
        let managerWifiIp = await self.connectionManager.wifiPeerIp
        var parts: [String] = []
        if let overrideIp, !overrideIp.isEmpty { parts.append("VPN \(overrideIp)") }
        if let derivedIp, !derivedIp.isEmpty, derivedIp != overrideIp { parts.append("VPN \(derivedIp)") }
        let wifi = wifiIp ?? managerWifiIp
        if let wifi, !wifi.isEmpty { parts.append("Wi-Fi \(wifi)") }
        return parts.isEmpty ? "không rõ địa chỉ" : parts.joined(separator: ", ")
    }

    func testDeviceConnection(ifaddr: String, timeout: Int) -> Bool {
        return NetworkUtils.testTCP(ip: ifaddr, port: self.gateway.servicePort, timeoutMs: timeout)
    }

    private func ensureDDIMounted() async throws(MinimuxerError) {
        let isMounted = (try? await self.gateway.isDDIMounted()) ?? false
        if isMounted {
            return
        }
        guard let mountPath = await state.lastDocsPath else
        {
            let activeProtocol = self.gateway.pairingFileType
            throw MinimuxerError.mount(protocol: activeProtocol, reason: "DDI mount path not set")
        }
        verboseLog("[minimuxer] DDI not mounted, mounting now before launching debug session...")
        try await self.mountDDI(docsPath: mountPath)
    }

    
    @discardableResult
    func mountDDI(docsPath: String) async throws(MinimuxerError) -> Bool {
        try await runWithChecks("while mounting DDI", catchAll: { .mount(protocol: self.activeProtocol, reason: $0) }) {
            let oldTask = await self.state.with { state -> Task<Bool, Error>? in
                state.lastDocsPath = docsPath
                let task = state.mountTask
                task?.cancel()
                state.mountTask = nil
                return task
            }
            _ = await oldTask?.result
            let mounter = self.mounter
            let task = Task.detached(priority: .medium) {
                try await mounter.mount(docsPath: docsPath)
            }
            await self.state.with {
                $0.mountTask = task
            }
            return try await task.value
        }
    }

    func isDDIMounted() async throws(MinimuxerError) -> Bool {
        try await runWithChecks("while checking DDI mount status", catchAll: { .mount(protocol: self.activeProtocol, reason: $0) }) {
            try await self.gateway.isDDIMounted()
        }
    }

    func fetchUDID() async throws(MinimuxerError) -> String {
        try await runWithChecks("while fetching device UDID", catchAll: MinimuxerError.fetchUDID) {
            try await self.gateway.fetchUDID()
        }
    }

    func sendIpaAfc(bundleId: String, ipaBytes: Data) async throws(MinimuxerError) {
        try await runWithChecks("while sending IPA via AFC", catchAll: MinimuxerError.rwAfc) {
            try await self.gateway.sendIpaAfc(bundleId: bundleId, ipaBytes: ipaBytes)
        }
    }

    func sendAppBundleAfc(bundleId: String, appURL: URL) async throws(MinimuxerError) {
        try await runWithChecks("while sending App Bundle via AFC", catchAll: MinimuxerError.rwAfc) {
            try await self.gateway.sendAppBundleAfc(bundleId: bundleId, appURL: appURL)
        }
    }

    func installIpa(bundleId: String) async throws(MinimuxerError) {
        try await runWithChecks("while installing IPA", catchAll: MinimuxerError.installApp) {
            try await self.gateway.installIpa(bundleId: bundleId)
        }
    }

    func installAppBundle(bundleId: String, appName: String) async throws(MinimuxerError) {
        try await runWithChecks("while installing App Bundle", catchAll: MinimuxerError.installApp) {
            try await self.gateway.installAppBundle(bundleId: bundleId, appName: appName)
        }
    }

    func removeApp(bundleId: String) async throws(MinimuxerError) {
        try await runWithChecks("while removing App", catchAll: MinimuxerError.uninstallApp) {
            try await self.gateway.removeApp(bundleId: bundleId)
        }
    }

    func wipeContainer(identifier: String) async throws(MinimuxerError) {
        try await runWithChecks("while wiping container", catchAll: MinimuxerError.uninstallApp) {
            try await self.gateway.wipeContainer(identifier: identifier)
        }
    }

    func debugApp(appId: String) async throws(MinimuxerError) {
        try await runWithChecks("while debugging App", catchAll: MinimuxerError.createDebug) {
            try await self.ensureDDIMounted()
            try await self.gateway.debugApp(appId: appId)
        }
    }

    func attachDebugger(pid: UInt32) async throws(MinimuxerError) {
        try await runWithChecks("while debugging process", catchAll: MinimuxerError.createDebug) {
            try await self.ensureDDIMounted()
            try await self.gateway.debugProcess(pid: pid)
        }
    }

    func installProvisioningProfile(profile: Data) async throws(MinimuxerError) {
        try await runWithChecks("while installing profile", catchAll: MinimuxerError.profileInstall) {
            try await self.gateway.installProvisioningProfile(profile: profile)
        }
    }

    func removeProvisioningProfile(id: String) async throws(MinimuxerError) {
        try await runWithChecks("while removing profile", catchAll: MinimuxerError.profileRemove) {
            try await self.gateway.removeProvisioningProfile(id: id)
        }
    }

    func dumpProfiles(docsPath: String, mode: ProfileDumpMode = .zip) async throws(MinimuxerError) -> String {
        try await runWithChecks("while dumping profiles", catchAll: MinimuxerError.createMisagent) {
            switch mode {
                case .raw:
                    verboseLog("[minimuxer] dumpProfiles(mode: .raw) dumping to: \(docsPath)")
                    return try await self.gateway.dumpProfiles(docsPath: docsPath)
                case .zip:
                    verboseLog("[minimuxer] dumpProfiles(mode: .zip) staging to temporary directory")
                    let tempDir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(UUID().uuidString)
                    defer {
                        verboseLog("[minimuxer] dumpProfiles(mode: .zip) cleaning up temporary directory: \(tempDir.path)")
                        try? FileManager.default.removeItem(at: tempDir)
                    }

                    let dumpedPath = try await self.gateway.dumpProfiles(docsPath: tempDir.path)
                    let zipURL = URL(fileURLWithPath: docsPath).appendingPathComponent("Profiles-\(ISO8601DateFormatter().string(from: Date())).zip")
                    verboseLog("[minimuxer] dumpProfiles(mode: .zip) compressing \(dumpedPath) -> \(zipURL.path)")
                    try FileManager.default.zipItem(at: URL(fileURLWithPath: dumpedPath), to: zipURL, shouldKeepParent: false)
                    verboseLog("[minimuxer] dumpProfiles(mode: .zip) successfully created archive: \(zipURL.path)")
                    return zipURL.path
            }
        }
    }

    func afcListDirectory(bundleId: String, path: String) async throws(MinimuxerError) -> [String] {
        try await runWithChecks("while listing AFC directory", catchAll: MinimuxerError.createAfc) {
            try await self.gateway.afcListDirectory(bundleId: bundleId, path: path)
        }
    }

    func afcReadFile(bundleId: String, path: String) async throws(MinimuxerError) -> Data {
        try await runWithChecks("while reading AFC file", catchAll: MinimuxerError.rwAfc) {
            try await self.gateway.afcReadFile(bundleId: bundleId, path: path)
        }
    }

    func afcGetFileInfo(bundleId: String, path: String) async throws(MinimuxerError) -> (isDirectory: Bool, fileSize: Int64) {
        try await runWithChecks("while getting AFC file info", catchAll: MinimuxerError.createAfc) {
            try await self.gateway.afcGetFileInfo(bundleId: bundleId, path: path)
        }
    }
}
