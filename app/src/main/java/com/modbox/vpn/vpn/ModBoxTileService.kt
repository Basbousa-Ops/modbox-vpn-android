package com.modbox.vpn.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.modbox.vpn.MainActivity
import com.modbox.vpn.R
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase

class ModBoxTileService : TileService() {

    companion object {
        fun requestUpdate(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, ModBoxTileService::class.java))
            } catch (_: Exception) {
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        AppRepository.init(applicationContext)
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        AppRepository.init(applicationContext)
        val phase = AppRepository.vpnState.value.phase
        if (phase == ConnectionPhase.CONNECTED || phase == ConnectionPhase.CONNECTING) {
            ModBoxVpnService.startDisconnect(this)
        } else {
            val prep = VpnService.prepare(this)
            if (prep != null || AppRepository.getSelectedProfile() == null) {
                val open = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        android.app.PendingIntent.getActivity(
                            this, 0, open,
                            android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                        )
                    )
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(open)
                }
            } else {
                ModBoxVpnService.startConnect(this)
            }
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val state = AppRepository.vpnState.value
        tile.state = when (state.phase) {
            ConnectionPhase.CONNECTED -> Tile.STATE_ACTIVE
            ConnectionPhase.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.vpn_tile_label)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (state.phase) {
                ConnectionPhase.CONNECTED -> state.activeProfileName.ifBlank { getString(R.string.vpn_tile_connected) }
                ConnectionPhase.CONNECTING -> getString(R.string.vpn_tile_connecting)
                else -> getString(R.string.vpn_tile_disconnected)
            }
        }
        tile.updateTile()
    }
}
