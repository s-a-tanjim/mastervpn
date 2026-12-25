package app.mastervpn.vpn

/** Who started the VPN service. Only this app and Android can. */
internal enum class StartedBy {
    APP,

    /** "Always-on VPN". */
    SYSTEM;

    companion object {
        const val APP_ACTION = "app.mastervpn.vpn.RUN"

        /** Android's own start has another action or, by its documentation, none. */
        fun of(action: String?): StartedBy = if (action == APP_ACTION) APP else SYSTEM
    }
}

/**
 * The system's start that Rust works for. Its number tells it from a later one,
 * for which an earlier end means nothing. The caller guards it.
 */
internal class SystemStart {
    private var last = 0
    private var held = false

    val isHeld: Boolean
        get() = held

    fun begin(): Int {
        held = true
        return ++last
    }

    fun isHeld(start: Int): Boolean = held && start == last

    /** Whether there was one. */
    fun letGo(): Boolean = held.also { held = false }
}

/** What the VPN's notification says. The numbers are `Notice`'s in Rust. */
internal enum class Notice(val number: Int, val text: Int) {
    CONNECTING(0, R.string.mastervpn_connecting),
    CONNECTED(1, R.string.mastervpn_connected),
    NOT_CONNECTED(2, R.string.mastervpn_not_connected);

    companion object {
        /** The one that claims least for a number that Rust does not have. */
        fun of(number: Int): Notice = values().firstOrNull { it.number == number } ?: NOT_CONNECTED
    }
}

/** What becomes of the service when a system's start is over. */
internal enum class Afterwards {
    /** Android has let go of it already, or a session of the user's runs on it. */
    NOTHING,
    LEAVE,

    /** The notification stays: only the user can help. */
    LEAVE_NOTICE;

    companion object {
        fun of(held: Boolean, hasSession: Boolean, needsUser: Boolean): Afterwards =
            when {
                !held || hasSession -> NOTHING
                needsUser -> LEAVE_NOTICE
                else -> LEAVE
            }
    }
}
