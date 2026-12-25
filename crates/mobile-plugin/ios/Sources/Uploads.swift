import Foundation

/// Deletes the copies that WebKit makes in the app's temporary directory for a
/// file input: a photo of its camera screen, and files and images the user
/// chose. WebKit deletes the latter with the web view at the earliest and the
/// photo not at all (`WKFileUploadPanel.mm`).
///
/// Tries all of them and throws the first failure.
func deleteUploads(in directory: URL) throws {
  let files = FileManager.default
  var failure: Error?
  for item in try files.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
  where ["WKWebFileUpload", "WKFileUploadPanel"].contains(where: item.lastPathComponent.hasPrefix) {
    do {
      try files.removeItem(at: item)
    } catch {
      failure = failure ?? error
    }
  }
  if let failure { throw failure }
}
