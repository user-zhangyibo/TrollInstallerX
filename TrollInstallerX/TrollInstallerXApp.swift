//
//  TrollInstallerXApp.swift
//  TrollInstallerX
//
//  Created by Alfie on 22/03/2024.
//  修改：包一层卡密闸门（ActivationGate）
//

import SwiftUI

@main
struct TrollInstallerXApp: App {
    var body: some Scene {
        WindowGroup {
            ActivationGate {
                MainView()
            }
            // Force status bar to be white
            .preferredColorScheme(.dark)
        }
    }
}
