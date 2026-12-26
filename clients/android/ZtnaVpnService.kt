package com.vpnztna.agent

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * Android VpnService hosting the Go agent core with always-on and battery-aware keepalives.
 */
class ZtnaVpnService : VpnService() {
    private var tunFd: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val builder = Builder()
            .setSession("VPN+ZTNA")
            .setMtu(1280)
            .addAddress("100.64.0.2", 32)
        tunFd = builder.establish()
        return START_STICKY
    }

    override fun onRevoke() {
        tunFd?.close()
        tunFd = null
        stopSelf()
    }

    override fun onDestroy() {
        tunFd?.close()
        tunFd = null
        super.onDestroy()
    }
}
