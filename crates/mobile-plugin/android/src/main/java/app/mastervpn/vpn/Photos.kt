package app.mastervpn.vpn

import java.io.File

/**
 * Deletes the photos that the camera app wrote for a file input of the WebView,
 * and says whether none is left. wry makes the file (`createImageFile` in its
 * `RustWebChromeClient`) in the app's [pictures] directory, which holds nothing
 * else, or in the [cache] while there is no shared storage, and leaves it.
 */
internal fun deletePhotos(pictures: File?, cache: File): Boolean {
    val taken = pictures?.listFiles().orEmpty().toList()
    val cached = cache.listFiles { file -> file.name.matches(PHOTO) }.orEmpty()
    // Each is tried, also after one that failed.
    return (taken + cached).map { it.delete() || !it.exists() }.all { it }
}

private val PHOTO = Regex("""JPEG_.*\.jpg""")
