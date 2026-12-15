import Foundation

enum L10n {
    static var isChinese: Bool {
        let preferred = Locale.preferredLanguages.first?.lowercased() ?? "zh"
        return preferred.hasPrefix("zh")
    }

    static func tr(_ zh: String, _ en: String) -> String {
        isChinese ? zh : en
    }

    static func remainingValidity(until date: Date?, now: Date = Date()) -> (label: String, level: ValidityUrgency) {
        guard let date else {
            return (tr("有效期未知", "Unknown"), .normal)
        }
        let seconds = date.timeIntervalSince(now)
        if seconds <= 0 {
            return (tr("已过期", "Expired"), .critical)
        }
        let hours = Int(seconds / 3600)
        if hours < 24 {
            let h = max(1, hours)
            return (tr("剩余 \(h) 小时", "\(h)h left"), .critical)
        }
        let days = Int(seconds / 86400)
        let remHours = (hours % 24)
        let text = isChinese
            ? (remHours > 0 ? "剩余 \(days) 天 \(remHours) 小时" : "剩余 \(days) 天")
            : (remHours > 0 ? "\(days)d \(remHours)h left" : "\(days)d left")
        if days < 3 {
            return (text, .warning)
        }
        return (text, .normal)
    }
}

enum ValidityUrgency {
    case normal
    case warning
    case critical
}
