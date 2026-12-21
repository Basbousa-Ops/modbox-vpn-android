package com.modbox.vpn.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.modbox.vpn.model.WifiBypassConfig

enum class WifiBypassAction {
    NONE,
    BYPASS_DISCONNECT,
    AUTO_RECONNECT
}

class WifiSsidMonitor(
    private val context: Context,
    private val onSsidChanged: (ssid: String?) -> Unit
) {
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start() {
        stop()
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                onSsidChanged(getCurrentSsid(context))
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    normalizeSsid((caps.transportInfo as? WifiInfo)?.ssid) ?: getCurrentSsid(context)
                } else {
                    getCurrentSsid(context)
                }
                onSsidChanged(ssid)
            }

            override fun onLost(network: Network) {
                onSsidChanged(null)
            }
        }
        callback = cb
        runCatching { cm.registerNetworkCallback(request, cb) }
    }

    fun stop() {
        val cb = callback ?: return
        callback = null
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    companion object {
        fun hasLocationPermission(context: Context): Boolean {
            return ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        }

        fun normalizeSsid(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val cleaned = raw.trim().removeSurrounding("\"").trim()
            if (cleaned.isEmpty() || cleaned.equals("<unknown ssid>", ignoreCase = true)) return null
            return cleaned
        }

        @Suppress("DEPRECATION")
        fun getCurrentSsid(context: Context): String? {
            if (!hasLocationPermission(context)) return null
            return runCatching {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                normalizeSsid(wm?.connectionInfo?.ssid)
            }.getOrNull()
        }

        fun isSsidBypassed(ssid: String?, config: WifiBypassConfig): Boolean {
            if (!config.enabled) return false
            val clean = normalizeSsid(ssid) ?: return false
            return config.bypassSsids.any { it.trim().equals(clean, ignoreCase = true) }
        }

        fun evaluateAction(
            currentSsid: String?,
            config: WifiBypassConfig,
            isVpnActive: Boolean,
            wasBypassedByWifi: Boolean
        ): WifiBypassAction {
            if (!config.enabled) return WifiBypassAction.NONE
            val bypassed = isSsidBypassed(currentSsid, config)
            return when {
                bypassed && isVpnActive -> WifiBypassAction.BYPASS_DISCONNECT
                !bypassed && wasBypassedByWifi && !isVpnActive && config.autoReconnect -> WifiBypassAction.AUTO_RECONNECT
                else -> WifiBypassAction.NONE
            }
        }
    }
}
