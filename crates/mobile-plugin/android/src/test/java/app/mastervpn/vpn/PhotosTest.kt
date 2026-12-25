package app.mastervpn.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PhotosTest {
    @get:Rule val folder = TemporaryFolder()

    private fun File.names() = list()!!.sorted()

    @Test
    fun everyPhotoGoesAndTheRestOfTheCacheStays() {
        val pictures = folder.newFolder("pictures")
        val cache = folder.newFolder("cache")
        repeat(2) { File.createTempFile("JPEG_20260102_030405_", ".jpg", pictures) }
        File.createTempFile("JPEG_20260102_030405_", ".jpg", cache)
        File(cache, "WebView").mkdir()
        assertTrue(deletePhotos(pictures, cache))
        assertEquals(emptyList<String>(), pictures.names())
        assertEquals(listOf("WebView"), cache.names())
    }

    @Test
    fun withoutPhotosOrSharedStorageNothingIsLeft() {
        assertTrue(deletePhotos(null, folder.root))
    }

    @Test
    fun aFileThatStaysIsReportedAndTheOthersStillGo() {
        val pictures = folder.newFolder("pictures")
        File(pictures, "a/kept").apply { parentFile!!.mkdir() }.createNewFile()
        File(pictures, "b.jpg").createNewFile()
        assertFalse(deletePhotos(pictures, folder.newFolder("cache")))
        assertEquals(listOf("a"), pictures.names())
    }
}
