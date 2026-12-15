package com.modbox.vpn

import android.app.Application
import com.modbox.vpn.data.AppRepository

class ModBoxApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        AppRepository.init(this)
    }
}
