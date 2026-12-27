package app.mastervpn.vpn

import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.annotation.RequiresApi
import kotlin.concurrent.thread

/**
 * Android starts it with what became of an IKEv2 session. It is not exported,
 * so no other app can.
 */
class VpnEventService : Service() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
                intent?.action == VpnEvent.ACTION
        ) {
            SystemVpn.hear(intent)
            // The state is read again at once.
            NativeBridge.tellVpnRevoked()
            if (!NativeBridge.isAttached) {
                tidyUp(startId)
                return START_NOT_STICKY
            }
        }
        stopSelf(startId)
        return START_NOT_STICKY
    }

    /** The app's process ended before the session did. Not for the main thread. */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun tidyUp(startId: Int) {
        thread {
            try {
                SystemVpn.stopIfOver()
            } catch (error: Exception) {
                // It stays on record for the next start of the app.
                Log.w("MasterVPN", "IKEv2 was not tidied up: ${error.javaClass.simpleName}")
            }
            stopSelf(startId)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
