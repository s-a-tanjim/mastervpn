package app.mastervpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.system.OsConstants
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * The system's side of the tunnel. It holds the VPN and keeps the process
 * alive; packets, keys and every decision are Rust's.
 */
class MasterVpnService : VpnService() {
    /** What the notification says. Guarded by `lock`. */
    private var shownConnected = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_RUN) {
            // Android ends an app that asked for this start and does not do it.
            enterForeground()
            lock.withLock {
                if (wanted) {
                    running = this
                    started.signalAll()
                } else {
                    leave()
                }
            }
        } else if (lock.withLock { running == null }) {
            // Always-on VPN starts it without a session, which it cannot make.
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    /** The user turned the VPN off, or another app's took over. */
    override fun onRevoke() {
        ended()
    }

    override fun onDestroy() {
        ended()
        super.onDestroy()
    }

    private fun ended() {
        val current = lock.withLock { (running === this).also { if (it) forget() } }
        if (current) NativeBridge.tellVpnRevoked()
        leave()
    }

    private fun leave() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** `null` when the user withdrew the permission. */
    private fun build(plan: TunnelPlan): Int? {
        val builder =
            Builder()
                .setSession(applicationInfo.loadLabel(packageManager).toString())
                .setMtu(plan.mtu)
                .setMetered(false)
        openApp()?.let(builder::setConfigureIntent)
        // Literals: nothing is looked up.
        plan.addresses.forEach { builder.addAddress(InetAddress.getByName(it.address), it.length) }
        plan.routes.forEach { builder.addRoute(InetAddress.getByName(it.address), it.length) }
        plan.dnsServers.forEach { builder.addDnsServer(InetAddress.getByName(it)) }
        plan.searchDomains.forEach { builder.addSearchDomain(it) }
        plan.untouched.forEach {
            builder.allowFamily(
                when (it) {
                    Family.IPV4 -> OsConstants.AF_INET
                    Family.IPV6 -> OsConstants.AF_INET6
                },
            )
        }
        plan.apps?.let { apps ->
            setApart(
                apps,
                allow = { isInstalled { builder.addAllowedApplication(it) } },
                disallow = { isInstalled { builder.addDisallowedApplication(it) } },
            )
        }
        return builder.establish()?.detachFd()
    }

    /** Whether the builder knew the package that [add] names. */
    private fun isInstalled(add: () -> Unit): Boolean =
        try {
            add()
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    private fun openApp(): PendingIntent? =
        packageManager.getLaunchIntentForPackage(packageName)?.let {
            PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
        }

    private fun enterForeground() {
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(
            NotificationChannel(
                CHANNEL,
                getString(R.string.mastervpn_channel),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
        val notification = notification(connected = false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(NOTIFICATION, notification)
        }
    }

    /** Anyone who holds the phone can read it: no profile, server or address. */
    private fun notification(connected: Boolean): Notification {
        val state = if (connected) R.string.mastervpn_connected else R.string.mastervpn_connecting
        val builder =
            Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.mastervpn_status)
                .setContentTitle(getString(state))
                .setContentIntent(openApp())
                .setCategory(Notification.CATEGORY_SERVICE)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    /** What Rust asks for, on its own threads. */
    internal companion object {
        private const val ACTION_RUN = "app.mastervpn.vpn.RUN"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private const val START_SECONDS = 5L

        private val lock = ReentrantLock()
        private val started = lock.newCondition()

        // Guarded by `lock`.
        private var wanted = false
        private var running: MasterVpnService? = null
        private var applied: String? = null

        private fun forget() {
            wanted = false
            running = null
            applied = null
        }

        /**
         * Replaces a VPN that is up; Android keeps that one until the new one
         * is. `null` without the user's permission. [onRevoke] waits for it, so
         * a VPN that ends right away is not taken for one in force.
         */
        fun establish(context: Context, settings: String): Int? {
            val plan = planTunnel(TunnelSettings.parse(settings))
            return lock.withLock {
                val descriptor = start(context).build(plan)
                applied = settings.takeIf { descriptor != null }
                descriptor
            }
        }

        /** The service, once Android has started it. Waiting lets go of `lock`. */
        private fun start(context: Context): MasterVpnService {
            running?.let { return it }
            wanted = true
            try {
                context.startForegroundService(
                    Intent(context, MasterVpnService::class.java).setAction(ACTION_RUN),
                )
                var left = TimeUnit.SECONDS.toNanos(START_SECONDS)
                while (running == null && wanted && left > 0) left = started.awaitNanos(left)
            } finally {
                wanted = running != null
            }
            return checkNotNull(running) { "Android did not start the VPN service" }
        }

        /** Android keeps a protected socket out of the VPN. */
        fun keepOut(socket: Int): Boolean =
            lock.withLock { running }?.protect(socket) ?: false

        fun applied(): String? = lock.withLock { applied }

        /** The TUN is closed. Waits until Android has taken the VPN down. */
        fun release() {
            val (service, settings) =
                lock.withLock { (running to applied).also { forget() } }
            service?.leave()
            settings?.let { Networks.awaitGone(TunnelSettings.parse(it).addresses) }
        }

        fun showConnected(connected: Boolean) {
            lock.withLock {
                val service = running?.takeIf { it.shownConnected != connected } ?: return
                service.shownConnected = connected
                service
                    .getSystemService(NotificationManager::class.java)
                    .notify(NOTIFICATION, service.notification(connected))
            }
        }

        /** Android's own setting, which only a running VPN can read. */
        fun alwaysOn(): AlwaysOn? =
            lock.withLock { running }?.let { AlwaysOn(it.isAlwaysOn, it.isLockdownEnabled) }
    }
}

/** "Always-on VPN" and "Block connections without VPN". */
internal data class AlwaysOn(val enabled: Boolean, val lockdown: Boolean)
