package app.pyxis.vpn

import android.graphics.Bitmap
import android.net.http.SslError
import android.os.Message
import android.view.KeyEvent
import android.webkit.ClientCertRequest
import android.webkit.HttpAuthHandler
import android.webkit.RenderProcessGoneDetail
import android.webkit.SafeBrowsingResponse
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient

/**
 * Handles the end of a WebView's renderer, tells each new page the
 * [ScreenEdges], and leaves everything else to [client], wry's, which serves
 * the app's files and decides on navigation. A callback that is missing here
 * would never reach it: `RendererWatchClientTest` compares them with Android's.
 */
@Suppress("OVERRIDE_DEPRECATION", "DEPRECATION")
internal class RendererWatchClient(
    private val client: WebViewClient,
    private val onRendererGone: (webView: WebView, crashed: Boolean) -> Unit,
) : WebViewClient() {
    /** `true`: handled, so the app goes on. */
    override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
        onRendererGone(view, detail.didCrash())
        return true
    }

    override fun shouldOverrideUrlLoading(view: WebView?, url: String?): Boolean =
        client.shouldOverrideUrlLoading(view, url)

    override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean =
        client.shouldOverrideUrlLoading(view, request)

    /** Called on a thread of the WebView's. */
    override fun shouldInterceptRequest(view: WebView?, url: String?): WebResourceResponse? =
        client.shouldInterceptRequest(view, url)

    /** Called on a thread of the WebView's. */
    override fun shouldInterceptRequest(
        view: WebView?,
        request: WebResourceRequest?,
    ): WebResourceResponse? = client.shouldInterceptRequest(view, request)

    override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) =
        client.onPageStarted(view, url, favicon)

    override fun onPageFinished(view: WebView?, url: String?) = client.onPageFinished(view, url)

    override fun onPageCommitVisible(view: WebView?, url: String?) {
        view?.let(ScreenEdges::tell)
        client.onPageCommitVisible(view, url)
    }

    override fun onLoadResource(view: WebView?, url: String?) = client.onLoadResource(view, url)

    override fun doUpdateVisitedHistory(view: WebView?, url: String?, isReload: Boolean) =
        client.doUpdateVisitedHistory(view, url, isReload)

    override fun onReceivedError(
        view: WebView?,
        errorCode: Int,
        description: String?,
        failingUrl: String?,
    ) = client.onReceivedError(view, errorCode, description, failingUrl)

    override fun onReceivedError(
        view: WebView?,
        request: WebResourceRequest?,
        error: WebResourceError?,
    ) = client.onReceivedError(view, request, error)

    override fun onReceivedHttpError(
        view: WebView?,
        request: WebResourceRequest?,
        errorResponse: WebResourceResponse?,
    ) = client.onReceivedHttpError(view, request, errorResponse)

    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) =
        client.onReceivedSslError(view, handler, error)

    override fun onReceivedClientCertRequest(view: WebView?, request: ClientCertRequest?) =
        client.onReceivedClientCertRequest(view, request)

    override fun onReceivedHttpAuthRequest(
        view: WebView?,
        handler: HttpAuthHandler?,
        host: String?,
        realm: String?,
    ) = client.onReceivedHttpAuthRequest(view, handler, host, realm)

    override fun onReceivedLoginRequest(
        view: WebView?,
        realm: String?,
        account: String?,
        args: String?,
    ) = client.onReceivedLoginRequest(view, realm, account, args)

    override fun onSafeBrowsingHit(
        view: WebView?,
        request: WebResourceRequest?,
        threatType: Int,
        callback: SafeBrowsingResponse?,
    ) = client.onSafeBrowsingHit(view, request, threatType, callback)

    override fun onTooManyRedirects(view: WebView?, cancelMsg: Message?, continueMsg: Message?) =
        client.onTooManyRedirects(view, cancelMsg, continueMsg)

    override fun onFormResubmission(view: WebView?, dontResend: Message?, resend: Message?) =
        client.onFormResubmission(view, dontResend, resend)

    override fun shouldOverrideKeyEvent(view: WebView?, event: KeyEvent?): Boolean =
        client.shouldOverrideKeyEvent(view, event)

    override fun onUnhandledKeyEvent(view: WebView?, event: KeyEvent?) =
        client.onUnhandledKeyEvent(view, event)

    override fun onScaleChanged(view: WebView?, oldScale: Float, newScale: Float) =
        client.onScaleChanged(view, oldScale, newScale)
}
