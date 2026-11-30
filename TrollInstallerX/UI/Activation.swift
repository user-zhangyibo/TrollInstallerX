//
//  Activation.swift
//  卡密闸门 —— 加在 TrollInstallerX 上，指向自己的验证服务
//
//  用法：把本文件放进 TrollInstallerX/ 目录，然后按 README 改一行入口。
//  依赖：SwiftUI / CryptoKit / Security（都是系统框架，无需额外配置）
//

import SwiftUI
import CryptoKit
import Security
import UIKit

// MARK: - 配置

enum OTAConfig {
    /// 你的卡密服务地址（nginx 反代到 127.0.0.1:18090）
    static let apiBase = "https://ota.flongli.top/api"
    /// 离线宽限（秒）：网络不可用时，已激活用户在此时长内仍可安装
    static let offlineGrace: TimeInterval = 30 * 60
    /// 卡密长度（与后台生成规则一致）
    static let codeLength = 14
}

// MARK: - Keychain

enum Keychain {
    private static let service = "com.ota.activation"

    static func set(_ value: String, for key: String) {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        SecItemAdd(add as CFDictionary, nil)
    }

    static func get(_ key: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - 设备指纹

enum DeviceInfo {
    /// IDFV + 机型 + 系统版本 的 SHA256，稳定且不可伪造得太容易
    static var fingerprint: String {
        let key = "dev.fingerprint"
        if let cached = Keychain.get(key) { return cached }
        let raw = [
            UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString,
            model(),
            UIDevice.current.systemVersion,
            String(UIScreen.main.bounds.width),
            TimeZone.current.identifier
        ].joined(separator: "|")
        let hash = SHA256.hash(data: Data(raw.utf8))
            .map { String(format: "%02x", $0) }.joined()
        Keychain.set(hash, for: key)
        UserDefaults.standard.set(hash, forKey: "dev.fingerprint.backup")
        return hash
    }

    static func model() -> String {
        var sys = utsname()
        uname(&sys)
        return withUnsafePointer(to: &sys.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) {
                String(cString: $0)
            }
        }
    }

    static var appVersion: String {
        (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "1.0"
    }
}

// MARK: - 验证状态

final class ActivationStore: ObservableObject {

    static let shared = ActivationStore()

    @Published var unlocked: Bool = false
    @Published var busy: Bool = false

    private let tokenKey = "act.token"
    private let timeKey  = "act.time"

    private init() {
        refreshState()
    }

    /// 本地是否处于已激活状态（含离线宽限）
    func refreshState() {
        guard Keychain.get(tokenKey) != nil else { unlocked = false; return }
        let last = UserDefaults.standard.double(forKey: timeKey)
        let elapsed = Date().timeIntervalSince1970 - last
        if last > 0 && elapsed > OTAConfig.offlineGrace {
            // 超过宽限期，需要联网确认一次
            unlocked = false
            heartbeat { _ in }
        } else {
            unlocked = true
        }
    }

    /// 联网心跳：token 仍有效 / 卡密没被停用
    func heartbeat(completion: @escaping (Bool) -> Void) {
        guard let token = Keychain.get(tokenKey) else {
            DispatchQueue.main.async { self.unlocked = false }
            return completion(false)
        }
        var req = URLRequest(url: URL(string: OTAConfig.apiBase + "/code/checkDevice")!, timeoutInterval: 12)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: [
            "device": DeviceInfo.fingerprint,
            "token": token
        ])
        URLSession.shared.dataTask(with: req) { data, _, _ in
            var ok = false
            if let data,
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               (obj["ok"] as? Bool) == true {
                ok = true
                UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: self.timeKey)
            }
            DispatchQueue.main.async {
                if ok { self.unlocked = true }
            }
            completion(ok)
        }.resume()
    }

    /// 用卡密兑换 token
    func activate(code: String, completion: @escaping (Bool, String) -> Void) {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        busy = true

        var req = URLRequest(url: URL(string: OTAConfig.apiBase + "/code/verify")!, timeoutInterval: 15)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: [
            "code": trimmed,
            "device": DeviceInfo.fingerprint,
            "ver": DeviceInfo.appVersion
        ])

        URLSession.shared.dataTask(with: req) { [weak self] data, _, error in
            func finish(_ ok: Bool, _ msg: String) {
                DispatchQueue.main.async {
                    self?.busy = false
                    if ok { self?.unlocked = true }
                    completion(ok, msg)
                }
            }

            if error != nil {
                return finish(false, "当前网络无法访问激活服务，请更换网络后重试")
            }
            guard let data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return finish(false, "服务器已响应，但暂时无法完成验证，请稍后重试")
            }
            if let ok = obj["ok"] as? Bool, ok, let token = obj["token"] as? String {
                Keychain.set(token, for: "act.token")
                UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: "act.time")
                UserDefaults.standard.set(trimmed, forKey: "act.code")
                return finish(true, "")
            }
            finish(false, (obj["msg"] as? String) ?? "激活失败，请检查激活码")
        }.resume()
    }

    /// 换机/重装后用于注销
    func reset() {
        Keychain.delete("act.token")
        Keychain.delete("dev.fingerprint")
        UserDefaults.standard.removeObject(forKey: "act.time")
        UserDefaults.standard.removeObject(forKey: "act.code")
        unlocked = false
    }
}

// MARK: - 闸门

struct ActivationGate<Content: View>: View {

    @StateObject private var store = ActivationStore.shared
    private let content: () -> Content

    init(@ViewBuilder content: @escaping () -> Content) {
        self.content = content
    }

    var body: some View {
        Group {
            if store.unlocked {
                content()
            } else {
                ActivationView(store: store)
            }
        }
        .onAppear { store.refreshState() }
    }
}

// MARK: - 激活界面

struct ActivationView: View {

    @ObservedObject var store: ActivationStore

    @State private var code = ""
    @State private var message = ""
    @State private var isError = false
    @State private var checking = false

    var body: some View {
        ZStack {
            LinearGradient(colors: [Color(hex: 0x0482d1), Color(hex: 0x0566ed)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
                .ignoresSafeArea()

            VStack(spacing: 18) {
                Spacer()

                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 54, weight: .semibold))
                    .foregroundColor(.white)

                Text("请输入激活码")
                    .font(.system(size: 24, weight: .semibold, design: .rounded))
                    .foregroundColor(.white)

                Text("激活后即可安装 TrollStore")
                    .font(.system(size: 14, weight: .medium, design: .rounded))
                    .foregroundColor(.white.opacity(0.65))

                HStack(spacing: 10) {
                    TextField("", text: $code)
                        .keyboardType(.asciiCapable)
                        .autocapitalization(.allCharacters)
                        .disableAutocorrection(true)

                        .font(.system(size: 17, weight: .semibold, design: .monospaced))
                        .foregroundColor(.white)
                        .padding(.horizontal, 14)
                        .frame(height: 50)
                        .background(Color.white.opacity(0.12))
                        .cornerRadius(12)
                        .onChange(of: code) { newValue in
                            // 只保留字母数字，并限制长度（防止粘贴超长）
                            let filtered = String(newValue.uppercased().filter { $0.isLetter || $0.isNumber })
                            let clipped = String(filtered.prefix(OTAConfig.codeLength))
                            if clipped != code { code = clipped }
                        }

                    Button {
                        if let s = UIPasteboard.general.string {
                            code = String(s.uppercased()
                                .filter { $0.isLetter || $0.isNumber }
                                .prefix(OTAConfig.codeLength))
                        }
                    } label: {
                        Image(systemName: "doc.on.clipboard")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundColor(.white)
                            .frame(width: 50, height: 50)
                            .background(Color.white.opacity(0.12))
                            .cornerRadius(12)
                    }
                }
                .padding(.horizontal, 24)

                if !message.isEmpty {
                    Text(message)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(isError ? Color(hex: 0xff6b6b) : .white.opacity(0.8))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 28)
                }

                Button {
                    guard !code.isEmpty else {
                        message = "激活码不能为空"; isError = true; return
                    }
                    message = ""
                    store.activate(code: code) { ok, msg in
                        checking = false
                        if ok { message = "" } else { message = msg; isError = true }
                    }
                    checking = true
                } label: {
                    ZStack {
                        RoundedRectangle(cornerRadius: 14)
                            .fill(Color.white)
                            .frame(height: 52)
                        if checking {
                            ProgressView().progressViewStyle(CircularProgressViewStyle(tint: Color(hex: 0x0566ed)))
                        } else {
                            Text("激活")
                                .font(.system(size: 17, weight: .semibold, design: .rounded))
                                .foregroundColor(Color(hex: 0x0566ed))
                        }
                    }
                }
                .disabled(checking)
                .padding(.horizontal, 24)

                Spacer()

                Text("设备号 \(DeviceInfo.fingerprint.prefix(12))…")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.white.opacity(0.35))
                    .padding(.bottom, 24)
            }
        }
    }
}
