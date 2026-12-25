import Foundation

/// Puts a tunnel's settings in force. `change` returns once iOS did what it was
/// asked, `nil` being to take all settings back; `record` gets what is in force
/// afterwards, or may be: only iOS's word that nothing is left makes it `nil`.
func putInForce<Settings>(
  _ settings: Settings, from json: Data,
  change: (Settings?) throws -> Void, record: (Data?) -> Void
) throws {
  do {
    try change(settings)
  } catch {
    // They may have come into force after the wait.
    let isGone = (try? change(nil)) != nil
    record(isGone ? nil : json)
    throw error
  }
  record(json)
}
