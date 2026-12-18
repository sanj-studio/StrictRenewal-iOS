import Foundation
import StrictRenewalCore
import UserNotifications

@MainActor final class ExpirationReminderManager {
    static let enabledKey = "strictRenewal.reminder.enabled"
    static let leadHoursKey = "strictRenewal.reminder.leadHours"
    private static let notificationIdentifier = "strictRenewal.expiration.reminder"

    private var scheduleGeneration = 0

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

    func cancelSchedule() {
        scheduleGeneration += 1
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: [Self.notificationIdentifier])
    }

    func updateSchedule(for apps: [ManagedAppTarget]) async -> String {
        let center = UNUserNotificationCenter.current()
        cancelSchedule()
        let generation = scheduleGeneration
        guard isEnabled else { return CoreL10n.tr("已关闭到期提醒", "Expiration reminders disabled") }

        let granted = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
        guard generation == scheduleGeneration else { return CoreL10n.tr("扫描结果待核实", "Inventory verification pending") }
        guard granted else { return CoreL10n.tr("未获得系统通知权限", "Notification permission denied") }

        let allExpirations: [(String, Date)] = apps.flatMap { app in
            var list: [(String, Date)] = []
            if let exp = app.profileExpiration { list.append((app.displayName, exp)) }
            for ext in app.extensions {
                if let exp = ext.profileExpiration { list.append(("\(app.displayName) · \(ext.displayName)", exp)) }
            }
            return list
        }
        guard let earliest = allExpirations.min(by: { $0.1 < $1.1 }) else {
            return CoreL10n.tr("暂无可提醒的应用有效期", "No app expiration dates to schedule")
        }

        let fireDate = earliest.1.addingTimeInterval(-Double(leadHours) * 3600)
        let content = UNMutableNotificationContent()
        content.title = CoreL10n.tr("Strict Renewal 续签提醒", "Strict Renewal Expiration Reminder")
        content.body = CoreL10n.tr(
            "\(earliest.0) 的签名描述文件将于 \(earliest.1.formatted(date: .abbreviated, time: .shortened)) 到期，请及时续签。",
            "\(earliest.0) provisioning profile expires on \(earliest.1.formatted(date: .abbreviated, time: .shortened))."
        )
        content.sound = .default

        let triggerDate = max(Date().addingTimeInterval(60), fireDate)
        let components = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: triggerDate)
        let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
        let request = UNNotificationRequest(identifier: Self.notificationIdentifier, content: content, trigger: trigger)
        try? await center.add(request)
        if generation != scheduleGeneration {
            center.removePendingNotificationRequests(withIdentifiers: [Self.notificationIdentifier])
            return CoreL10n.tr("扫描结果待核实", "Inventory verification pending")
        }
        return CoreL10n.tr(
            "已设置提醒：\(triggerDate.formatted(date: .abbreviated, time: .shortened))",
            "Reminder scheduled: \(triggerDate.formatted(date: .abbreviated, time: .shortened))"
        )
    }
}
