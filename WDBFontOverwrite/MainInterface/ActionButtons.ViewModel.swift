//
//  ActionButtons.ViewModel.swift
//  WDBFontOverwrite
//
//  Created by Noah Little on 9/2/2023.
//

import UIKit.UIApplication

extension ActionButtons {
    struct ViewModel {
        func clearKBCache() {
            _UIKeyboardCache.purge()
        }
        
        @available(iOS 15, *)
        func respringModern() {
            // The old helper used CVE-2022-46689 to obtain a TCC token before
            // sending this XPC. The FrontBoard crash message itself does not
            // need TCC; send it directly on iOS 27.
            xpc_crasher(UnsafeMutablePointer<CChar>(
                mutating: "com.apple.frontboard.systemappservices"))
        }
        
        @available(iOS, deprecated: 15)
        func respringLegacy() {
            let sharedApplication = UIApplication.shared
            let windows = sharedApplication.windows
            if let window = windows.first {
                while true {
                    window.snapshotView(afterScreenUpdates: false)
                }
            }
        }
    }
}
