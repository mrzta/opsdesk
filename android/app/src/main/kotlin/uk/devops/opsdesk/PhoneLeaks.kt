package uk.devops.opsdesk

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address
import java.net.Inet6Address
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

/** Inspects Android's active VPN and underlying networks without calling any external service. */
object PhoneLeaks {
    private const val WAIT_MS = 1_500L

    suspend fun check(context: Context, vpnOn: Boolean, config: ConfigSummary?): LeakReport {
        val now = System.currentTimeMillis()
        if (!vpnOn) {
            return PhoneLogic.evaluateLeaks(
                vpnOn = false,
                config = config,
                vpnDns = emptyList(),
                vpnHasIpv6Addr = false,
                vpnHasDefaultV4 = false,
                vpnHasDefaultV6 = false,
                otherHasIpv6Addr = false,
                otherHasDefaultV6 = false,
                nowMs = now,
            )
        }
        val cm = context.getSystemService(ConnectivityManager::class.java)
            ?: return PhoneLogic.evaluateLeaks(
                vpnOn = true,
                config = config,
                vpnDns = emptyList(),
                vpnHasIpv6Addr = false,
                vpnHasDefaultV4 = false,
                vpnHasDefaultV6 = false,
                otherHasIpv6Addr = false,
                otherHasDefaultV6 = false,
                nowMs = now,
            )

        val vpnProps = findVpnLinkProperties(cm)
        val otherProps = findNonVpnLinkProperties(cm)

        val vpnDns = vpnProps?.dnsServers?.mapNotNull { it.hostAddress?.substringBefore('%') }.orEmpty()
        val vpnHasV6Addr = vpnProps?.linkAddresses?.any {
            val addr = it.address
            addr is Inet6Address && !addr.isLinkLocalAddress
        } ?: false
        val vpnHasDefaultV4 = vpnProps?.routes?.any { it.isDefaultRoute && it.destination.address is Inet4Address } ?: false
        val vpnHasDefaultV6 = vpnProps?.routes?.any { it.isDefaultRoute && it.destination.address is Inet6Address } ?: false

        val otherHasV6Addr = otherProps?.linkAddresses?.any {
            val addr = it.address
            addr is Inet6Address && !addr.isLinkLocalAddress
        } ?: false
        val otherHasDefaultV6 = otherProps?.routes?.any { it.isDefaultRoute && it.destination.address is Inet6Address } ?: false

        return PhoneLogic.evaluateLeaks(
            vpnOn = true,
            config = config,
            vpnDns = vpnDns,
            vpnHasIpv6Addr = vpnHasV6Addr,
            vpnHasDefaultV4 = vpnHasDefaultV4,
            vpnHasDefaultV6 = vpnHasDefaultV6,
            otherHasIpv6Addr = otherHasV6Addr,
            otherHasDefaultV6 = otherHasDefaultV6,
            nowMs = now,
        )
    }

    private suspend fun findVpnLinkProperties(cm: ConnectivityManager): LinkProperties? {
        val active = cm.activeNetwork
        if (active != null && cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
            cm.getLinkProperties(active)?.let { return it }
        }
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        return awaitLinkProperties(cm, request)
    }

    private suspend fun findNonVpnLinkProperties(cm: ConnectivityManager): LinkProperties? {
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                cm.getLinkProperties(active)?.let { return it }
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        return awaitLinkProperties(cm, request)
    }

    private suspend fun awaitLinkProperties(cm: ConnectivityManager, request: NetworkRequest): LinkProperties? {
        var registered: ConnectivityManager.NetworkCallback? = null
        return try {
            withTimeoutOrNull(WAIT_MS) {
                suspendCancellableCoroutine { cont ->
                    var finished = false
                    val callback = object : ConnectivityManager.NetworkCallback() {
                        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                            if (!finished) {
                                finished = true
                                cont.resume(linkProperties)
                            }
                        }

                        override fun onAvailable(network: Network) {
                            val props = cm.getLinkProperties(network)
                            if (props != null && !finished) {
                                finished = true
                                cont.resume(props)
                            }
                        }
                    }
                    registered = callback
                    try {
                        cm.registerNetworkCallback(request, callback)
                    } catch (_: RuntimeException) {
                        registered = null
                        if (!finished) {
                            finished = true
                            cont.resume(null)
                        }
                    }
                }
            }
        } finally {
            registered?.let { cb ->
                try {
                    cm.unregisterNetworkCallback(cb)
                } catch (_: IllegalArgumentException) {
                    // Already unregistered.
                }
            }
        }
    }
}
