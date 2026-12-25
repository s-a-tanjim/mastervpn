import UIKit

/// Covers the app's windows while it is not active: iOS takes the picture for
/// the app switcher then, and a window can show a profile. Screenshots cannot
/// be kept out. UNVERIFIED: never compiled or run.
final class WindowCover: NSObject {
  private var covers: [UIView] = []

  override init() {
    super.init()
    let center = NotificationCenter.default
    center.addObserver(
      self, selector: #selector(cover),
      name: UIApplication.willResignActiveNotification, object: nil)
    center.addObserver(
      self, selector: #selector(uncover),
      name: UIApplication.didBecomeActiveNotification, object: nil)
  }

  @MainActor @objc private func cover() {
    uncover()
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    covers = scenes.flatMap { $0.windows }.map { window in
      let cover = UIView(frame: window.bounds)
      cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      cover.backgroundColor = .systemBackground
      window.addSubview(cover)
      return cover
    }
  }

  @MainActor @objc private func uncover() {
    covers.forEach { $0.removeFromSuperview() }
    covers = []
  }
}
