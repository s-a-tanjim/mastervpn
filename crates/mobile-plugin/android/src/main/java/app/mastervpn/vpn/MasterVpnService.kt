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
import android.util.Log
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * The system's side of the tunnel. It holds the VPN and keeps the process
 * alive; packets, keys and every decision are Rust's.
 */
class MasterVpnService : VpnService() {
    /** What the notification says. Guarded by `lock`. */
    private var shown = Notice.CONNECTING

    /** Android's number of the last start it delivered. Guarded by `lock`. */
    private var lastStart = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Android ends an app that asked for this start and does not do it, and
        // soon a service in the background.
        enterForeground()
        lock.withLock { lastStart = startId }
        when (StartedBy.of(intent?.action)) {
            StartedBy.APP ->
                lock.withLock {
                    if (wanted) {
                        running = this
                        started.signalAll()
                    } else {
                        leave(startId)
                    }
                }
            StartedBy.SYSTEM -> connectForSystem()
        }
        return START_NOT_STICKY
    }

    /** Connects what the user chose for "Always-on VPN", unless a session runs. */
    private fun connectForSystem() {
        SystemVpn.record.alwaysOn = true
        val start =
            lock.withLock {
                if (running != null) return
                running = this
                started.signalAll()
                systemStart.begin()
            }
        automatic.execute {
            val needsUser =
                try {
                    NativeBridge.connectForSystem(start)
                } catch (error: LinkageError) {
                    Log.e("MasterVPN", "Rust's library did not load", error)
                    true
                }
            finishSystemStart(start, needsUser)
        }
    }

    private fun finishSystemStart(start: Int, needsUser: Boolean) {
        lock.withLock {
            val held = systemStart.isHeld(start)
            val afterwards = Afterwards.of(held, hasSession = applied != null, needsUser)
            when {
                afterwards != Afterwards.NOTHING -> forget()
                // The session goes on as one that the app started.
                held -> systemStart.letGo()
            }
            when (afterwards) {
                Afterwards.NOTHING -> {}
                Afterwards.LEAVE -> leave(lastStart)
                Afterwards.LEAVE_NOTICE -> leaveNotice(lastStart)
            }
        }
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
        val start =
            lock.withLock {
                if (running !== this) return
                forget()
                lastStart
            }
        NativeBridge.tellVpnRevoked()
        leave(start)
    }

    private fun leave(start: Int) =
        endStart(start) { stopForeground(STOP_FOREGROUND_REMOVE) }

    /** Tapping the notification that stays opens the app. */
    private fun leaveNotice(start: Int) =
        endStart(start) {
            stopForeground(STOP_FOREGROUND_DETACH)
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION, notification(Notice.NOT_CONNECTED, ongoing = false))
        }

    /**
     * Stops the service unless a later start needs it: one that arrived has gone
     * to the foreground on this same thread, and for one on its way Android
     * keeps the service.
     */
    private fun endStart(start: Int, leaveForeground: () -> Unit) =
        mainExecutor.execute {
            if (lock.withLock { lastStart } == start) {
                leaveForeground()
                stopSelf(start)
            }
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
        leftOut =
            plan.apps?.let { apps ->
                setApart(
                    apps,
                    packageName,
                    allow = { isInstalled { builder.addAllowedApplication(it) } },
                    disallow = { isInstalled { builder.addDisallowedApplication(it) } },
                )
            } ?: 0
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
        val notification = notification(lock.withLock { shown })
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
    private fun notification(notice: Notice, ongoing: Boolean = true): Notification {
        val builder =
            Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.mastervpn_status)
                .setContentTitle(getString(notice.text))
                .setContentIntent(openApp())
                .setCategory(Notification.CATEGORY_SERVICE)
                .setOngoing(ongoing)
                .setAutoCancel(!ongoing)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    /** What Rust asks for, on its own threads. */
    internal companion object {
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private const val START_SECONDS = 5L

        private val lock = ReentrantLock()
        private val started = lock.newCondition()

        /** Where Rust works for a start by the system, one after another. */
        private val automatic = Executors.newSingleThreadExecutor()

        // Guarded by `lock`.
        private var wanted = false
        private var running: MasterVpnService? = null
        private var applied: String? = null
        private var leftOut = 0
        private val systemStart = SystemStart()

        private fun forget() {
            // Android can use the service again.
            running?.shown = Notice.CONNECTING
            wanted = false
            running = null
            applied = null
            if (systemStart.letGo()) NativeBridge.tellSystemStartEnded()
        }

        fun isHeld(start: Int): Boolean = lock.withLock { systemStart.isHeld(start) }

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

        /**
         * Runs the service without a VPN of its own, for a session of Android's
         * IKEv2 client, until [release].
         */
        fun hold(context: Context) {
            lock.withLock { start(context) }
        }

        /** The service, once Android has started it. Waiting lets go of `lock`. */
        private fun start(context: Context): MasterVpnService {
            running?.let { return it }
            wanted = true
            try {
                context.startForegroundService(
                    Intent(context, MasterVpnService::class.java).setAction(StartedBy.APP_ACTION),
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

        fun appsLeftOut(): Int = lock.withLock { leftOut }

        /**
         * The TUN is closed. Waits until Android has taken the VPN down. The
         * service stays for a start by the system, which can go on with another
         * session.
         */
        fun release() {
            val settings =
                lock.withLock {
                    applied.also {
                        if (systemStart.isHeld) {
                            applied = null
                        } else {
                            val service = running
                            forget()
                            service?.leave(service.lastStart)
                        }
                    }
                }
            settings?.let { Networks.awaitGone(TunnelSettings.parse(it).addresses) }
        }

        fun show(notice: Notice) {
            lock.withLock {
                val service = running?.takeIf { it.shown != notice } ?: return
                service.shown = notice
                service
                    .getSystemService(NotificationManager::class.java)
                    .notify(NOTIFICATION, service.notification(notice))
            }
        }

        /**
         * Whether Android keeps this app's VPN on, as far as it tells: a start of
         * its own is under way, or a VPN that runs says so.
         */
        fun isAlwaysOn(): Boolean =
            lock.withLock { systemStart.isHeld } || alwaysOn()?.enabled == true

        /** Android's own setting, which only a running VPN can read. */
        fun alwaysOn(): AlwaysOn? {
            val (service, hasVpn) = lock.withLock { (running ?: return null) to (applied != null) }
            val told = AlwaysOn(service.isAlwaysOn, service.isLockdownEnabled)
            // Without a VPN Android says "off" whatever is set.
            if (told.enabled || hasVpn) SystemVpn.record.alwaysOn = told.enabled
            return told
        }
    }
}

/** "Always-on VPN" and "Block connections without VPN". */
internal data class AlwaysOn(val enabled: Boolean, val lockdown: Boolean)
