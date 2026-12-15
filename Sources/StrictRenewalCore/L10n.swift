import Foundation

public enum AppLanguage: String, CaseIterable, Identifiable, Sendable {
    case system
    case english
    case chinese

    public var id: String { rawValue }

    public var pickerTitle: String {
        switch self {
        case .system: return CoreL10n.tr("跟随系统 / System", "System / 跟随系统")
        case .english: return "English"
        case .chinese: return "简体中文"
        }
    }
}

public enum CoreL10n {
    public static let defaultsKey = "strictRenewal.appLanguage"

    public static var currentLanguage: AppLanguage {
        get {
            guard let raw = UserDefaults.standard.string(forKey: defaultsKey),
                  let lang = AppLanguage(rawValue: raw) else {
                return .system
            }
            return lang
        }
        set {
            UserDefaults.standard.set(newValue.rawValue, forKey: defaultsKey)
        }
    }

    public static var isChinese: Bool {
        switch currentLanguage {
        case .chinese:
            return true
        case .english:
            return false
        case .system:
            let preferred = Locale.preferredLanguages.first?.lowercased() ?? "en"
            return preferred.hasPrefix("zh")
        }
    }

    public static func tr(_ zh: String, _ en: String) -> String {
        isChinese ? zh : en
    }
}
