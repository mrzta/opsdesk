package uk.devops.opsdesk

enum class WidgetVpnStatus { NOT_SET_UP, OFF, CONNECTING, NO_ANSWER, ON, TURNING_OFF }

enum class WidgetDot { IDLE, OK, WARN, BAD }

data class WidgetDisplayState(
    val status: WidgetVpnStatus,
    val stateText: String,
    val buttonText: String,
    val buttonEnabled: Boolean,
    /** True only when the tunnel is up and the server answered recently. */
    val isOn: Boolean,
    val exitText: String,
    val showExitRow: Boolean,
    val opensAppOnButton: Boolean,
    val statusDescription: String,
    val buttonDescription: String,
    val exitDescription: String,
    val dot: WidgetDot,
)

/** Pure rules and wording for the home screen VPN widget. */
object WidgetLogic {
    const val ACTION_TOGGLE = "uk.devops.opsdesk.WIDGET_TOGGLE"
    const val ACTION_STATUS_LOOK = "uk.devops.opsdesk.WIDGET_STATUS_LOOK"
    const val WIDE_MIN_WIDTH_DP = 240
    const val NO_ANSWER_AFTER_MS = 15_000L
    val STATUS_LOOK_DELAYS_MS: List<Long> = listOf(5_000L, 15_000L, 30_000L, 60_000L)

    val PROVIDER_ACTIONS: Set<String> = setOf(
        "android.appwidget.action.APPWIDGET_UPDATE",
        "android.appwidget.action.APPWIDGET_UPDATE_OPTIONS",
        "android.appwidget.action.APPWIDGET_DELETED",
        "android.appwidget.action.APPWIDGET_ENABLED",
        // Newer versions of Android send only this one for the first widget; without it the widget stays empty.
        "android.appwidget.action.APPWIDGET_ENABLE_AND_UPDATE",
        "android.appwidget.action.APPWIDGET_DISABLED",
        "android.appwidget.action.APPWIDGET_RESTORED",
    )

    fun isWide(minWidthDp: Int): Boolean = minWidthDp >= WIDE_MIN_WIDTH_DP

    fun isAllowedProviderAction(action: String?): Boolean = action != null && action in PROVIDER_ACTIONS

    fun isAllowedToggleAction(action: String?): Boolean = action == ACTION_TOGGLE
    fun isAllowedStatusLookAction(action: String?): Boolean = action == ACTION_STATUS_LOOK

    fun formatExitLabel(client: String?, lastExit: String?): String = when {
        client == null -> ""
        lastExit == null -> "Exit node: tap to choose"
        lastExit.isEmpty() -> "Out through this server"
        else -> "Out through $lastExit"
    }

    fun describe(
        phone: PhoneVpn,
        lastExit: String?,
        needsPermission: Boolean,
        nowMs: Long,
        lockOn: Boolean = false,
    ): WidgetDisplayState {
        if (phone.client == null) {
            return WidgetDisplayState(
                status = WidgetVpnStatus.NOT_SET_UP,
                stateText = "Set up in the app",
                buttonText = "Set up",
                buttonEnabled = true,
                isOn = false,
                exitText = "",
                showExitRow = false,
                opensAppOnButton = true,
                statusDescription = "VPN is not set up. Set up in the app.",
                buttonDescription = "Open OpsDesk VPN to set up this phone.",
                exitDescription = "",
                dot = WidgetDot.IDLE,
            )
        }

        val status = when {
            !phone.on && phone.busy -> WidgetVpnStatus.CONNECTING
            phone.on && phone.busy -> WidgetVpnStatus.TURNING_OFF
            !phone.on -> WidgetVpnStatus.OFF
            phone.answered -> WidgetVpnStatus.ON
            phone.held -> WidgetVpnStatus.CONNECTING
            phone.error != null -> WidgetVpnStatus.NO_ANSWER
            phone.lastHandshakeMs > 0L -> WidgetVpnStatus.NO_ANSWER
            phone.connectedSinceMs > 0L && (nowMs - phone.connectedSinceMs) >= NO_ANSWER_AFTER_MS ->
                WidgetVpnStatus.NO_ANSWER
            else -> WidgetVpnStatus.CONNECTING
        }

        val (stateText, dot, statusDesc) = when (status) {
            WidgetVpnStatus.ON -> Triple("On", WidgetDot.OK, "VPN is on. Tap to open OpsDesk VPN.")
            WidgetVpnStatus.CONNECTING -> Triple("Connecting", WidgetDot.WARN, "VPN is connecting. Tap to open OpsDesk VPN.")
            WidgetVpnStatus.NO_ANSWER -> Triple(
                "No answer",
                WidgetDot.BAD,
                "VPN has no answer from the server. Tap to open OpsDesk VPN.",
            )
            WidgetVpnStatus.TURNING_OFF -> Triple(
                "Turning off",
                WidgetDot.WARN,
                "VPN is turning off. Tap to open OpsDesk VPN.",
            )
            WidgetVpnStatus.OFF -> Triple(
                "Off",
                if (phone.error != null) WidgetDot.BAD else WidgetDot.IDLE,
                if (phone.error != null) {
                    "VPN is off. ${phone.error}. Tap to open OpsDesk VPN."
                } else {
                    "VPN is off. Tap to open OpsDesk VPN."
                },
            )
            WidgetVpnStatus.NOT_SET_UP -> Triple(
                "Set up in the app",
                WidgetDot.IDLE,
                "VPN is not set up. Set up in the app.",
            )
        }

        val opensAppOnButton = UnlockRules.opensApp(phone, needsPermission, lockOn)
        val (buttonText, buttonEnabled, buttonDesc) = when {
            phone.busy -> Triple("…", false, "Please wait.")
            phone.on && opensAppOnButton -> Triple("Turn off", true, "Turn off VPN. Opens OpsDesk VPN, which asks who you are.")
            phone.on -> Triple("Turn off", true, "Turn off VPN.")
            opensAppOnButton -> Triple("Turn on", true, "Turn on VPN. Opens OpsDesk VPN to allow permission.")
            else -> Triple("Turn on", true, "Turn on VPN.")
        }

        val exitText = formatExitLabel(phone.client, lastExit)
        val exitDesc = when (lastExit) {
            null -> "Exit node not checked yet. Tap to choose an exit node."
            "" -> "Out through this server. Tap to choose an exit node."
            else -> "Out through $lastExit. Tap to choose an exit node."
        }

        return WidgetDisplayState(
            status = status,
            stateText = stateText,
            buttonText = buttonText,
            buttonEnabled = buttonEnabled,
            isOn = status == WidgetVpnStatus.ON,
            exitText = exitText,
            showExitRow = true,
            opensAppOnButton = opensAppOnButton,
            statusDescription = statusDesc,
            buttonDescription = buttonDesc,
            exitDescription = exitDesc,
            dot = dot,
        )
    }
}
