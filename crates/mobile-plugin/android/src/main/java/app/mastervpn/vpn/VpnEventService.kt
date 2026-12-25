package app.mastervpn.vpn

import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder

/**
 * Android starts it with what became of an IKEv2 session. It is not exported,
 * so no other app can.
 */
class VpnEventService : Service() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                intent?.action == VpnEvent.ACTION
        ) {
            SystemVpn.hear(intent)
            // The state is read again at once.
            NativeBridge.tellVpnRevoked()
        }
        stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
