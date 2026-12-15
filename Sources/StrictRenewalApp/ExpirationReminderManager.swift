import Foundation
import StrictRenewalCore
import UserNotifications

@MainActor final class ExpirationReminderManager {
    static let enabledKey = "strictRenewal.reminder.enabled"
    static let leadHoursKey = "strictRenewal.reminder.leadHours"
    private static let notificationIdentifier = "strictRenewal.expiration.reminder"

    var isEnabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.enabledKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.enabledKey) }
    }

    var leadHours: Int {
        get {
            let v = UserDefaults.standard.integer(forKey: Self.leadHoursKey)
            return v > 0 ? v : 24
        }
        set { UserDefaults.standard.set(newValue, forKey: Self.leadHoursKey) }
    }

    func updateSchedule(for apps: [ManagedAppTarget]) async -> String {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [Self.notificationIdentifier])
        guard isEnabled else { return "已关闭到期提醒" }

        let granted = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
        guard granted else { return "未获得系统通知权限" }

        let allExpirations: [(String, Date)] = apps.flatMap { app in
            var list: [(String, Date)] = []
            if let exp = app.profileExpiration { list.append((app.displayName, exp)) }
            for ext in app.extensions {
                if let exp = ext.profileExpiration { list.append(("\(app.displayName) · \(ext.displayName)", exp)) }
            }
            return list
        }
        guard let earliest = allExpirations.min(by: { $0.1 < $1.1 }) else {
            return "暂无可提醒的应用有效期"
        }

        let fireDate = earliest.1.addingTimeInterval(-Double(leadHours) * 3600)
        let content = UNMutableNotificationContent()
        content.title = "Strict Renewal 续签提醒"
        content.body = "\(earliest.0) 的签名描述文件将于 \(earliest.1.formatted(date: .abbreviated, time: .shortened)) 到期，请及时续签。"
        content.sound = .default

        let triggerDate = max(Date().addingTimeInterval(60), fireDate)
        let components = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: triggerDate)
        let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
        let request = UNNotificationRequest(identifier: Self.notificationIdentifier, content: content, trigger: trigger)
        try? await center.add(request)
        return "已设置提醒：\(triggerDate.formatted(date: .abbreviated, time: .shortened))"
    }
}
