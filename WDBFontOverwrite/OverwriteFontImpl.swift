//
//  OverwriteFontImpl.swift
//  WDBFontOverwrite
//
//  Created by Zhuowei Zhang on 2022-12-25.
//

import UIKit
import UniformTypeIdentifiers

func overwriteWithFont(name: String) async {
    let fontURL = Bundle.main.url(
        forResource: name,
        withExtension: nil,
        subdirectory: "RepackedFonts"
    )!
    let modernTarget = "/System/Library/Fonts/Core/SFUI.ttf"
    let legacyTarget = "/System/Library/Fonts/CoreUI/SFUI.ttf"
    let targetPath = FileManager.default.fileExists(atPath: modernTarget)
        ? modernTarget : legacyTarget
    await overwriteWithFont(
        fontURL: fontURL,
        pathToTargetFont: targetPath
    )
}

func overwriteWithFont(
    fontURL: URL,
    pathToTargetFont: String
) async {
    overwriteWithFontImpl(
        fontURL: fontURL,
        pathToTargetFont: pathToTargetFont
    )
}

/// Overwrite the system font in the in-memory file cache using Terminus on
/// iOS 27 (H13). The public WDB presets are WOFF2; their headers are adjusted
/// to fill the existing target file, then Terminus makes the MAP_SHARED
/// font mapping writable and the bytes are copied in userspace.
func overwriteWithFontImpl(
    fontURL: URL,
    pathToTargetFont: String
) {
    guard let sourceData = try? Data(contentsOf: fontURL) else {
        sendImportMessage(.failure("Unable to read the replacement font."))
        return
    }
    var fontData = sourceData
    guard !fontData.isEmpty else {
        sendImportMessage(.failure("The replacement font is empty."))
        return
    }

    // Check the target size before preparing a WOFF2 header for it.
    let fd = open(pathToTargetFont, O_RDONLY | O_CLOEXEC)
    if fd == -1 {
        sendImportMessage(.failure("Unable to open font."))
        return
    }
    let originalFontSize = lseek(fd, 0, SEEK_END)
    close(fd)
    guard originalFontSize > 0 else {
        sendImportMessage(.failure("Unable to determine the target font size."))
        return
    }
    guard originalFontSize >= fontData.count else {
        sendImportMessage(.failure("Font too big."))
        return
    }

    if fontData.count >= 0x30 &&
       fontData[0..<4] == Data([0x77, 0x4f, 0x46, 0x32]) {
        // WOFF2 length/private-data fields are patched to cover the original
        // target file size. Terminus zero-fills the tail, making this valid
        // private data without needing the old CVE's page-offset trick.
        var replacement = fontData
        withUnsafeBytes(of: UInt32(originalFontSize).bigEndian) {
            replacement.replaceSubrange(0x8..<0x8 + 4, with: $0)
        }
        withUnsafeBytes(of: UInt32(replacement.count).bigEndian) {
            replacement.replaceSubrange(0x28..<0x28 + 4, with: $0)
        }
        withUnsafeBytes(of: UInt32(Int(originalFontSize) - replacement.count).bigEndian) {
            replacement.replaceSubrange(0x2c..<0x2c + 4, with: $0)
        }
        fontData = replacement
    }

    updateProgress(total: true, progress: Double(fontData.count))
    let result: Int32 = fontData.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return -1 }
        return wdb_terminus_overwrite_font(
            pathToTargetFont, base, raw.count
        )
    }
    if result != 0 {
        let reason = String(cString: wdb_terminus_last_error())
        sendImportMessage(.failure(reason.isEmpty ?
            "Terminus font overwrite failed (\(result))." : reason))
        return
    }
    updateProgress(total: false, progress: Double(fontData.count))
    sendImportMessage(.success)
    print("WDBTerminus: wrote \(pathToTargetFont)")
}

func sendImportMessage(_ message: ProgressManager.ImportStatus) {
    Task { @MainActor in
        ProgressManager.shared.importResults.append(message)
    }
}

func updateProgress(total: Bool, progress: Double) {
    Task { @MainActor in
        if total {
            ProgressManager.shared.totalProgress = progress
        } else {
            ProgressManager.shared.completedProgress = progress
        }
    }
}

func dumpCurrentFont() {
    let documentDirectory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[
        0
    ].path
    let pathToTargetFont = documentDirectory + "/SFUI_dump.ttf"
    let modernTarget = "/System/Library/Fonts/Core/SFUI.ttf"
    let legacyTarget = "/System/Library/Fonts/CoreUI/SFUI.ttf"
    let pathToRealTargetFont = FileManager.default.fileExists(atPath: modernTarget)
        ? modernTarget : legacyTarget
    let origData = try! Data(contentsOf: URL(fileURLWithPath: pathToRealTargetFont))
    try! origData.write(to: URL(fileURLWithPath: pathToTargetFont))
}

func overwriteWithCustomFont(
    name: String,
    targetPaths: [String]?
) async {
    let documentDirectory = FileManager.default.urls(
        for: .documentDirectory,
        in: .userDomainMask
    )[0]
    
    let fontURL = documentDirectory.appendingPathComponent(name)
    guard FileManager.default.fileExists(atPath: fontURL.path) else {
        await MainActor.run {
            ProgressManager.shared.message = "No custom font imported"
        }
        return
    }
    
    if let targetPaths {
        for path in targetPaths {
            if (access(path, F_OK) == 0) {
                await overwriteWithFont(
                    fontURL: fontURL,
                    pathToTargetFont: path
                )
            }
        }
    } else {
        await MainActor.run {
            ProgressManager.shared.message = "Either targetName or targetNames must be provided"
        }
    }
}

enum TTCRepackMode {
    case woff2
    case firstFontOnly
}

func importCustomFontImpl(
    fileURL: URL,
    targetURL: URL,
    ttcRepackMode: TTCRepackMode = .woff2
) async -> String? {
    // read first 16k of font
    try? FileManager.default.removeItem(at: targetURL)
    try! FileManager.default.copyItem(at: fileURL, to: targetURL)
    return nil
}
