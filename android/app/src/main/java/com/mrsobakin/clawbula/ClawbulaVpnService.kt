package com.mrsobakin.clawbula

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.system.OsConstants
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Foreground [VpnService] that configures the TUN interface from native settings,
 * hands the detached fd to `libclawbula.so`, and pushes underlay address updates on
 * network changes.
 *
 * All native lifecycle calls run serialized on a single worker thread so start, reload,
 * address updates, and stop never overlap. Public state is published via [VpnState].
 */
class ClawbulaVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.mrsobakin.clawbula.START"
        const val ACTION_STOP = "com.mrsobakin.clawbula.STOP"
        const val ACTION_RELOAD = "com.mrsobakin.clawbula.RELOAD"
        private const val TAG = "ClawbulaApp"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1
        private const val ADDR_DEBOUNCE_MS = 500L
        private const val APPS_DEBOUNCE_MS = 2000L
        private const val NOTIF_POLL_MS = 10_000L
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val scope = MainScope()
    private lateinit var store: ConfigStore
    private lateinit var connectivity: ConnectivityManager

    /** Active non-VPN networks and their latest link properties. */
    private val networks = ConcurrentHashMap<Network, LinkProperties>()
    private var callbackRegistered = false

    /** Network the newest native UDP sockets were bound to in [protectSocket], or null if unbound. */
    @Volatile private var socketNetwork: Network? = null

    /** Last underlay address string pushed to native code (worker thread only). */
    private var pushedAddrs: String? = null

    private val handle get() = VpnState.handle
    private val status get() = VpnState.status.value

    private fun setStatus(s: VpnState.Status) = VpnState.update(this, s)

    override fun onCreate() {
        super.onCreate()
        store = ConfigStore(this)
        connectivity = getSystemService(ConnectivityManager::class.java)
        scope.launch { followNode() }
        // Keep the notification in sync regardless of which component triggered the poll.
        scope.launch { VpnState.node.collect { notifyStatus() } }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> onWorker {
                stopNode(null)
                finish()
            }
            ACTION_RELOAD -> onWorker {
                if (handle == 0L) finish() else reloadNode()
            }
            // ACTION_START, always-on start (VpnService.SERVICE_INTERFACE), or START_STICKY restart (null).
            else -> {
                // startForeground() must be called after every startForegroundService(), even if already running.
                goForeground()
                onWorker {
                    if (!startNode()) finish()
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over or the user revoked VPN permission.
        onWorker {
            stopNode(getString(R.string.revoked))
            finish()
        }
    }

    override fun onDestroy() {
        // Cancel pending main-thread callbacks before shutting down the worker.
        scope.cancel()
        unregisterPackageReceiver()
        main.removeCallbacks(addrUpdate)
        onWorker { stopNode(status.message) }
        worker.shutdown()
        super.onDestroy()
    }

    /** Schedules [task] on the worker thread, dropping it if the service is already destroying. */
    private fun onWorker(task: () -> Unit) {
        try {
            worker.execute(task)
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "service destroyed, dropped a task")
        }
    }

    // Node lifecycle (worker thread)

    /** Config currently running in native code; used to roll back if a restart fails. */
    private var runningConfig: String? = null

    /** Newly established TUN left open after a failed restart hold (see [restartNode]); closed on next stop or restart. */
    private var stranded: ParcelFileDescriptor? = null

    private fun closeStranded() {
        try {
            stranded?.close()
        } catch (e: IOException) {
            Log.w(TAG, "closing the stranded interface: $e")
        }
        stranded = null
    }

    private fun startNode(): Boolean {
        if (handle != 0L) return true
        setStatus(VpnState.Status(phase = VpnState.Phase.STARTING))
        try {
            val cfg = store.config()
                ?: return fail(getString(R.string.no_config))
            val tun = TunConfig.fromJson(Clawbula.tunSettings(cfg))
            tunProblem(tun)?.let { return fail(it) }
            val pfd = establish(tun) ?: return fail(getString(R.string.no_permission))
            startNative(cfg, tun, pfd)
            return true
        } catch (e: Exception) {
            return fail(e.message ?: e.toString())
        }
    }

    /**
     * Establishes a new TUN interface for [tun], or returns null without VPN permission.
     * Calling this while an older TUN is open immediately switches system routing to the
     * new interface while keeping the old fd valid until closed.
     */
    private fun establish(tun: TunConfig): ParcelFileDescriptor? {
        val b = Builder()
            .setSession(tun.name.ifEmpty { "Clawbula" })
            .setMtu(tun.mtu)
            .setConfigureIntent(activityIntent())
        tun.addresses.forEach { b.addAddress(it.address, it.prefix) }
        // A mesh-only IPv4 VPN must not block IPv6 outside it; a full IPv4 tunnel keeps it blocked.
        if (tun.allowIpv6) b.allowFamily(OsConstants.AF_INET6)
        tun.dns.forEach { b.addDnsServer(it) }
        tun.searchDomains.forEach { b.addSearchDomain(it) }
        // Route dummy DNS addresses into the TUN so the node intercepts all DNS queries.
        if (interceptsDns(tun)) {
            tun.dnsIntercept.forEach {
                val a = InetAddress.getByName(it)
                b.addDnsServer(a)
                b.addRoute(a, if (a is Inet4Address) 32 else 128)
            }
        }
        // Snapshot UIDs matching what Builder resolves below; concurrent package changes are caught by packageReceiver.
        val apps = listedApps(tun, ::uidOf)
        // Keep local/LAN ranges outside the tunnel even when unsafe routes cover 0.0.0.0/0 or ::/0.
        val canExclude = Build.VERSION.SDK_INT >= 33
        val vr = vpnRoutes(tun, LOCAL_RANGES, canExclude)
        vr.routes.forEach { b.addRoute(it.inet(), it.len) }
        if (canExclude) vr.excluded.forEach { b.excludeRoute(IpPrefix(it.inet(), it.len)) }
        applyApps(b, tun)
        val pfd = b.establish() ?: return null
        builtApps = apps
        if (vr.excluded.isNotEmpty()) Log.i(TAG, "outside the tunnel: ${vr.excluded}")
        return pfd
    }

    /** Starts the native node on [pfd]; native code owns and closes the detached fd even on failure. */
    private fun startNative(cfg: String, tun: TunConfig, pfd: ParcelFileDescriptor) {
        pushedAddrs = null
        val h = Clawbula.start(cfg, pfd.detachFd(), this)
        VpnState.handle = h
        runningConfig = cfg
        if (Build.VERSION.SDK_INT >= 29 && interceptsDns(tun)) startDnsPump(h)
        setStatus(
            VpnState.Status(
                phase = VpnState.Phase.RUNNING,
                tun = tun,
                since = SystemClock.elapsedRealtime(),
                alwaysOn = Build.VERSION.SDK_INT >= 29 && isAlwaysOn,
                lockdown = Build.VERSION.SDK_INT >= 29 && isLockdownEnabled,
            ),
        )
        Log.i(TAG, "started, addresses ${tun.addresses}, routes ${tun.routes}")
        registerNetworkCallback()
        registerPackageReceiver()
        // Re-check once to cover any package install/uninstall between establish() and receiver registration.
        scheduleAppsCheck()
        goForeground()
    }

    /** Applies `[android]` split-tunneling rules to [b], skipping uninstalled packages (see [appRules]). */
    private fun applyApps(b: Builder, tun: TunConfig) {
        val rules = appRules(tun, packageName) { uidOf(it) != null }
        if (rules.skipped.isNotEmpty()) Log.w(TAG, "split tunneling: not installed, skipped: ${rules.skipped}")
        for (p in rules.allowed) {
            try {
                b.addAllowedApplication(p)
            } catch (e: PackageManager.NameNotFoundException) {
                Log.w(TAG, "split tunneling: $p disappeared")
            }
        }
        for (p in rules.disallowed) {
            try {
                b.addDisallowedApplication(p)
            } catch (e: PackageManager.NameNotFoundException) {
                Log.w(TAG, "split tunneling: $p disappeared")
            }
        }
        when {
            tun.includedApps.isNotEmpty() -> Log.i(TAG, "split tunneling: only ${rules.allowed} use the VPN")
            rules.disallowed.isNotEmpty() -> Log.i(TAG, "split tunneling: ${rules.disallowed} bypass the VPN")
        }
    }

    private fun uidOf(pkg: String): Int? = try {
        if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0)).uid
        } else {
            @Suppress("DEPRECATION")
            packageManager.getApplicationInfo(pkg, 0).uid
        }
    } catch (e: PackageManager.NameNotFoundException) {
        null
    }

    private fun fail(msg: String): Boolean {
        Log.e(TAG, "start failed: $msg")
        setStatus(VpnState.Status(phase = VpnState.Phase.STOPPED, message = msg, error = true))
        return false
    }

    private fun stopNode(message: String?) {
        unregisterPackageReceiver()
        unregisterNetworkCallback()
        stopNative()
        setStatus(VpnState.Status(phase = VpnState.Phase.STOPPED, message = message))
    }

    /** Stops the node (which closes its TUN fd and sockets), nothing else. */
    private fun stopNative() {
        closeStranded()
        val h = handle
        if (h == 0L) return
        VpnState.handle = 0L
        runningConfig = null
        try {
            Clawbula.stop(h)
        } catch (e: Exception) {
            Log.w(TAG, "stop: $e")
        }
        Log.i(TAG, "stopped")
    }

    /**
     * Applies the stored config. The native side builds a new node on the
     * same TUN interface and sockets (every tunnel handshakes again, a brief
     * interruption). Changed addresses, routes, MTU or app lists need a new
     * TUN interface, and a few settings (listen port, routines, ...) new
     * sockets, so then the node is restarted instead. A config that fails
     * to load, or that the app cannot run ([tunProblem]), keeps the running
     * node untouched; see [restartNode] for a restart that fails.
     */
    private fun reloadNode() {
        val h = handle
        if (h == 0L) return
        try {
            val cfg = store.config() ?: throw IllegalStateException(getString(R.string.no_config))
            val tun = TunConfig.fromJson(Clawbula.tunSettings(cfg))
            tunProblem(tun)?.let { throw IllegalStateException(it) }
            // A stranded interface (a restart that gave up) is the one the
            // system routes into, and nobody reads it: only a restart helps.
            if (stranded != null || tun != status.tun || !Clawbula.reload(h, cfg)) {
                Log.i(TAG, "TUN, app or socket settings changed (or a stranded interface), restarting")
                restartNode(cfg, tun)
                return
            }
            runningConfig = cfg
            setStatus(status.copy(message = getString(R.string.reloaded), error = false))
        } catch (e: Exception) {
            Log.e(TAG, "reload failed: ${e.message}")
            setStatus(status.copy(message = getString(R.string.reload_failed, e.message ?: e.toString()), error = true))
        }
    }

    /**
     * Replaces the running node with one for [cfg]. The new interface is
     * established while the old one is still up, so the VPN never goes
     * away in between (traffic waits in the new interface while the node
     * restarts, instead of leaving outside the VPN); the old node and its
     * fd go next, since the new node may need its listen port.
     *
     * The native side closes the fd it was given also when its start
     * fails, so a dup of the new interface's fd is held until a node runs
     * on some interface: until the new node started, or else until the
     * interface for the previous config is established, which takes over
     * directly from the held one. So there is no moment without a VPN
     * interface. If the new node does not start, the previous config runs
     * again, with the error shown; the saved config is left as the user
     * wrote it. Only if that fails too the VPN stops.
     *
     * The hold is mandatory: if the dup fails (no fds left), the restart
     * stops before touching the running node and the reload fails. The new
     * interface has taken over by then, so it stays open ([stranded]),
     * unread: traffic stays in the VPN and is dropped rather than leaving
     * outside it, until the next reload, stop or restart.
     */
    private fun restartNode(cfg: String, tun: TunConfig) {
        val previous = runningConfig
        val previousTun = status.tun
        val pfd = establish(tun)
            ?: throw IllegalStateException(getString(R.string.no_permission))
        val hold = try {
            pfd.dup()
        } catch (e: IOException) {
            closeStranded()
            stranded = pfd
            throw IllegalStateException("cannot hold the new interface, kept the running node: ${e.message}")
        }
        closeStranded()
        try {
            // Registered again by the start, which hands the new node the
            // current addresses.
            unregisterNetworkCallback()
            stopNative()
            val err = try {
                startNative(cfg, tun, pfd)
                return
            } catch (e: Exception) {
                e.message ?: e.toString()
            }
            Log.e(TAG, "restart with the new config failed: $err")
            // Whatever of the failed start got going.
            unregisterNetworkCallback()
            stopNative()
            if (previous != null && previousTun != null) {
                try {
                    val old = establish(previousTun) ?: throw IllegalStateException(getString(R.string.no_permission))
                    startNative(previous, previousTun, old)
                    setStatus(status.copy(message = getString(R.string.reload_failed, err), error = true))
                    return
                } catch (e: Exception) {
                    Log.e(TAG, "restart with the previous config failed too: ${e.message}")
                    unregisterNetworkCallback()
                    stopNative()
                }
            }
            fail(err)
            finish()
        } finally {
            try {
                hold.close()
            } catch (e: IOException) {
                Log.w(TAG, "closing the held interface: $e")
            }
        }
    }

    private fun finish() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        // A notifyStatus under way on the main thread may have posted it again.
        main.post {
            if (handle == 0L) getSystemService(NotificationManager::class.java).cancel(NOTIFICATION_ID)
        }
    }

    // ---- lookups that are not the overlay's ------------------------------

    /**
     * Whether the node takes the VPN's lookups ([TunConfig.dnsIntercept]).
     * The rest is resolved with [DnsResolver], which Android 10 brought:
     * before it the VPN leaves DNS to the network.
     */
    private fun interceptsDns(tun: TunConfig) = Build.VERSION.SDK_INT >= 29 && tun.dnsIntercept.isNotEmpty()

    /** The answers go straight back to the node, on the resolver's thread. */
    private val dnsCallbacks = Executor { it.run() }

    /**
     * Resolves the lookups node [h] hands out on the network underneath,
     * as that network resolves them (its servers, its private DNS), and
     * gives the node the answers. Its thread ends when the node stops.
     */
    @RequiresApi(29)
    private fun startDnsPump(h: Long) {
        Thread({
            val resolver = DnsResolver.getInstance()
            while (true) {
                val q = try {
                    Clawbula.dnsQuery(h)
                } catch (e: Exception) {
                    Log.w(TAG, "dnsQuery: $e")
                    null
                } ?: break
                if (q.size < 8) continue
                val id = ByteBuffer.wrap(q, 0, 8).long
                val net = underlyingNetwork()
                if (net == null) {
                    Clawbula.dnsAnswer(h, id, null)
                    continue
                }
                val answer = object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) = Clawbula.dnsAnswer(h, id, answer)
                    override fun onError(e: DnsResolver.DnsException) = Clawbula.dnsAnswer(h, id, null)
                }
                try {
                    resolver.rawQuery(net, q.copyOfRange(8, q.size), DnsResolver.FLAG_EMPTY, dnsCallbacks, null, answer)
                } catch (e: Exception) {
                    Log.w(TAG, "rawQuery: $e")
                    Clawbula.dnsAnswer(h, id, null)
                }
            }
        }, "clawbula-dns").start()
    }

    /** The network the lookups go out on: a validated one, Wi-Fi first. */
    private fun underlyingNetwork(): Network? {
        val caps = networks.keys.mapNotNull { n -> connectivity.getNetworkCapabilities(n)?.let { n to it } }
        return caps.sortedByDescending { (_, c) ->
            (if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 2 else 0) +
                (if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) 1 else 0)
        }.firstOrNull()?.first ?: networks.keys.firstOrNull()
    }

    // ---- network changes -------------------------------------------------

    /**
     * Called by the node for every UDP socket it opens, from any thread,
     * before any traffic: protects it from the VPN and binds it to
     * [underlyingNetwork], so it never moves to another network by itself
     * (a flow that opens on a new network without the node knowing gets no
     * junk first; see [networksChanged]). With no network, or when the bind
     * fails, it stays unbound and follows the default network. False fails
     * the socket.
     */
    fun protectSocket(fd: Int): Boolean {
        if (!protect(fd)) return false
        // At the start no callback has named a network yet: the default one.
        val net = underlyingNetwork() ?: connectivity.activeNetwork?.takeIf {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
        }
        if (net != null) {
            try {
                // A dup of the same socket, closed again.
                ParcelFileDescriptor.fromFd(fd).use { net.bindSocket(it.fileDescriptor) }
            } catch (e: Exception) {
                Log.w(TAG, "binding a socket to network $net failed, it follows the default network: $e")
            }
        }
        // Also after a failed bind: tried again on the next network only.
        socketNetwork = net
        return true
    }

    private val netCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            networks[network] = lp
            networksChanged(addrs = true)
        }

        override fun onLost(network: Network) {
            networks.remove(network)
            networksChanged(addrs = true)
        }

        // Validation changes which network is [underlyingNetwork].
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (networks.containsKey(network)) networksChanged(addrs = false)
        }
    }

    /**
     * A network came, went or changed ([addrs]: its addresses may have).
     * When [underlyingNetwork] is not the one the node's sockets are bound
     * to, the node gets new sockets on it at once ([pushLocalAddrs]): the
     * old ones stay on their network, so nothing leaves on the new one
     * before that. Address changes alone are coalesced.
     */
    private fun networksChanged(addrs: Boolean) {
        val net = underlyingNetwork()
        if (net != null && net != socketNetwork) {
            main.removeCallbacks(addrUpdate)
            onWorker { pushLocalAddrs() }
        } else if (addrs) {
            scheduleAddrUpdate()
        }
    }

    private val addrUpdate = Runnable { onWorker { pushLocalAddrs() } }

    private fun registerNetworkCallback() {
        if (callbackRegistered) return
        // The default request already excludes VPNs; say so anyway.
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivity.registerNetworkCallback(req, netCallback)
        callbackRegistered = true
        // Without any network no callback comes: look once anyway.
        scheduleAddrUpdate()
    }

    private fun unregisterNetworkCallback() {
        main.removeCallbacks(addrUpdate)
        if (!callbackRegistered) return
        try {
            connectivity.unregisterNetworkCallback(netCallback)
        } catch (e: IllegalArgumentException) {
            // Not registered.
        }
        callbackRegistered = false
        networks.clear()
    }

    /** Coalesces the burst of callbacks a network switch produces. */
    private fun scheduleAddrUpdate() {
        main.removeCallbacks(addrUpdate)
        main.postDelayed(addrUpdate, ADDR_DEBOUNCE_MS)
    }

    /**
     * Tells the node about the current underlay addresses, with new sockets
     * when [underlyingNetwork] is not the network its sockets are on (see
     * [networksChanged]); it sends a lighthouse update and punches every
     * tunnel, so peers learn the new address right away instead of at the
     * next update interval. Nothing when neither changed.
     */
    private fun pushLocalAddrs() {
        val h = handle
        if (h == 0L) return
        val nets = networks.toMap()
        val addrs = advertisedAddrs(nets.values.flatMap(::addrsOf))
        val underlay = nets.map { (n, lp) -> "${transportName(n)}: ${advertisedAddrs(addrsOf(lp)).replace(",", ", ")}" }.sorted()
        if (status.running && (status.online != nets.isNotEmpty() || status.underlay != underlay)) {
            setStatus(status.copy(online = nets.isNotEmpty(), underlay = underlay))
        }
        val net = underlyingNetwork()
        val newSockets = net != null && net != socketNetwork
        if (!newSockets && addrs == pushedAddrs) return
        pushedAddrs = addrs
        val on = if (newSockets) ", new sockets on network $net" else ""
        Log.i(TAG, "network change, local addresses: ${addrs.ifEmpty { "(none, re-reading interfaces)" }}$on")
        try {
            Clawbula.setLocalAddrs(h, addrs.ifEmpty { null }, newSockets)
        } catch (e: Exception) {
            Log.w(TAG, "setLocalAddrs: ${e.message}")
        }
    }

    private fun addrsOf(lp: LinkProperties): List<String> =
        lp.linkAddresses.mapNotNull { la -> la.address.hostAddress?.let { "$it/${la.prefixLength}" } }

    /** `Wi-Fi`, `Cellular`, `Ethernet`, or the interface's name. */
    private fun transportName(n: Network): String {
        val caps = connectivity.getNetworkCapabilities(n)
        return when {
            caps == null -> null
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> getString(R.string.transport_wifi)
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> getString(R.string.transport_cellular)
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> getString(R.string.transport_ethernet)
            else -> null
        } ?: networks[n]?.interfaceName ?: getString(R.string.transport_other)
    }

    // ---- package changes -------------------------------------------------

    /**
     * [listedApps] of the interface last built: the Builder resolved the app
     * lists to these uids.
     */
    private var builtApps: Map<String, Int> = emptyMap()
    private var receiverRegistered = false

    /**
     * An app of the lists installed, uninstalled or reinstalled while
     * connected: the interface is built again ([checkApps]). Main thread.
     */
    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val tun = status.tun ?: return
            if (!isListedApp(tun, intent.data?.schemeSpecificPart)) return
            scheduleAppsCheck()
        }
    }

    /** Runs [checkApps] [APPS_DEBOUNCE_MS] from now, coalescing a burst. */
    private fun scheduleAppsCheck() {
        main.removeCallbacks(appsCheck)
        main.postDelayed(appsCheck, APPS_DEBOUNCE_MS)
    }

    private val appsCheck = Runnable { onWorker { checkApps() } }

    /**
     * Registered from the first start until the stop (a restart keeps it).
     * Synchronized: the worker registers, the main thread may unregister
     * ([onDestroy]).
     */
    @Synchronized
    private fun registerPackageReceiver() {
        if (receiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        // Only the system sends these; nothing needs to reach us from other apps.
        ContextCompat.registerReceiver(this, packageReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        receiverRegistered = true
    }

    @Synchronized
    private fun unregisterPackageReceiver() {
        main.removeCallbacks(appsCheck)
        if (!receiverRegistered) return
        try {
            unregisterReceiver(packageReceiver)
        } catch (e: IllegalArgumentException) {
            // Not registered.
        }
        receiverRegistered = false
    }

    /**
     * Rebuilds the interface (the make-before-break [restartNode], with the
     * running config) when the listed apps' uids no longer match the ones
     * it was built with.
     */
    private fun checkApps() {
        if (handle == 0L) return
        val tun = status.tun ?: return
        val cfg = runningConfig ?: return
        val now = listedApps(tun, ::uidOf)
        if (now == builtApps) return
        Log.i(TAG, "split tunneling: listed apps changed (${builtApps.keys} -> ${now.keys}), rebuilding the interface")
        try {
            restartNode(cfg, tun)
        } catch (e: Exception) {
            Log.e(TAG, "rebuilding the interface failed: ${e.message}")
            setStatus(status.copy(message = getString(R.string.reload_failed, e.message ?: e.toString()), error = true))
        }
    }

    // ---- notification ----------------------------------------------------

    private fun activityIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /**
     * Keeps the notification saying how the node is doing: looks at it when
     * the state changes and every [NOTIF_POLL_MS] while the screen is on
     * (nobody reads it otherwise).
     */
    private suspend fun followNode() {
        val power = getSystemService(PowerManager::class.java)
        VpnState.status.collectLatest { st ->
            if (!st.running) return@collectLatest
            while (true) {
                if (power.isInteractive) {
                    VpnState.poll()
                    notifyStatus()
                }
                delay(NOTIF_POLL_MS)
            }
        }
    }

    /** The title and the text: what is wrong (else connected or still connecting), then the peers and our addresses. */
    private fun notificationLines(): Pair<String, String> {
        val st = status
        val tun = st.tun
        if (handle == 0L || tun == null) return getString(R.string.connecting) to ""
        val addrs = tun.addresses.joinToString(", ") { it.address }
        val node = VpnState.node.value
            ?: return getString(if (st.online) R.string.connecting else R.string.problem_no_network) to addrs
        val h = health(node, st.online)
        return (problemText(resources, h) ?: getString(if (node.connected) R.string.connected else R.string.connecting)) to
            getString(R.string.notif_text, peersText(resources, h), addrs)
    }

    /** What the notification says now; built on the main thread and on the worker. */
    @Volatile
    private var shownLines: Pair<String, String>? = null

    private fun notification(lines: Pair<String, String>): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW),
            )
            Notification.Builder(this, CHANNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val stop = PendingIntent.getService(
            this, 1, Intent(this, ClawbulaVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        shownLines = lines
        return builder
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(lines.first)
            .setContentText(lines.second.ifEmpty { null })
            .setContentIntent(activityIntent())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
            .build()
    }

    private fun goForeground() {
        val n = notification(notificationLines())
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, n)
        }
    }

    /** Replaces the notification when what it says changed. Main thread. */
    private fun notifyStatus() {
        val lines = notificationLines()
        if (handle == 0L || lines == shownLines) return
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(lines))
    }
}

/** Starts the service (VPN permission must already be granted). */
fun startVpnService(context: Context) {
    val i = Intent(context, ClawbulaVpnService::class.java).setAction(ClawbulaVpnService.ACTION_START)
    if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
}

/** Sends a stop or reload to the running service. */
fun sendVpnAction(context: Context, action: String) {
    context.startService(Intent(context, ClawbulaVpnService::class.java).setAction(action))
}
