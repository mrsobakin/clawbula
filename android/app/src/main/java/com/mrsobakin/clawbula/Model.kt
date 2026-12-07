package com.mrsobakin.clawbula

import java.math.BigInteger
import java.net.InetAddress
import org.json.JSONArray
import org.json.JSONObject

data class Cidr(val address: String, val prefix: Int) {
    override fun toString() = "$address/$prefix"

    companion object {
        fun parse(s: String): Cidr {
            val slash = s.lastIndexOf('/')
            require(slash > 0) { "not a CIDR: $s" }
            val prefix = s.substring(slash + 1).toIntOrNull()
            require(prefix != null && prefix >= 0) { "not a CIDR: $s" }
            return Cidr(s.substring(0, slash), prefix)
        }
    }
}

/** VpnService.Builder parameters computed by native code from the TOML config. */
data class TunConfig(
    val name: String,
    val mtu: Int,
    val disabled: Boolean,
    val addresses: List<Cidr>,
    val routes: List<Cidr>,
    val includedApps: List<String> = emptyList(),
    val excludedApps: List<String> = emptyList(),
    /** Custom VPN DNS servers from `android.dns`; empty uses the underlying network's DNS. */
    val dns: List<String> = emptyList(),
    val searchDomains: List<String> = emptyList(),
    /**
     * Dummy DNS server addresses routed into the TUN when `[dns]` is enabled.
     * The native node resolves overlay names and forwards other queries via [Clawbula.dnsQuery].
     */
    val dnsIntercept: List<String> = emptyList(),
    /**
     * Let IPv6 bypass the VPN (`allowFamily(AF_INET6)`): no IPv6 address on the TUN and no
     * full IPv4 tunnel, where the builder's default of blocking IPv6 only gets in the way.
     */
    val allowIpv6: Boolean = false,
) {
    companion object {
        fun fromJson(json: String): TunConfig {
            val o = JSONObject(json)
            return TunConfig(
                name = o.optString("name"),
                mtu = o.getInt("mtu"),
                disabled = o.optBoolean("disabled"),
                addresses = o.getJSONArray("addresses").strings().map(Cidr::parse),
                routes = o.getJSONArray("routes").strings().map(Cidr::parse),
                includedApps = o.optJSONArray("included_apps")?.strings() ?: emptyList(),
                excludedApps = o.optJSONArray("excluded_apps")?.strings() ?: emptyList(),
                dns = o.optJSONArray("dns")?.strings() ?: emptyList(),
                searchDomains = o.optJSONArray("search_domains")?.strings() ?: emptyList(),
                dnsIntercept = o.optJSONArray("dns_intercept")?.strings() ?: emptyList(),
                allowIpv6 = o.optBoolean("allow_ipv6"),
            )
        }
    }
}

/** Returns an error reason if [tun] cannot run on Android VpnService, or null if valid. */
fun tunProblem(tun: TunConfig): String? = when {
    tun.disabled -> "tun.disabled is set; the app needs a TUN device"
    tun.addresses.isEmpty() -> "the certificate has no networks"
    else -> null
}

/**
 * Snapshot of the running node from [Clawbula.status] (`crates/net/src/runtime/status.rs`).
 * Timestamps are Unix milliseconds from the node's clock; [now] is the snapshot timestamp.
 */
data class NodeStatus(
    val now: Long,
    val name: String,
    val networkId: String,
    /** Node start timestamp; preserved across in-place reloads. */
    val started: Long,
    val version: String,
    val networks: List<String>,
    val unsafeNetworks: List<String>,
    val groups: List<String>,
    /** Listen address of the overlay DNS server (`[dns]`), if enabled. */
    val dns: String?,
    val listen: List<String>,
    val lighthouses: List<String>,
    val amLighthouse: Boolean,
    /** Known host count (present only on lighthouses). */
    val knownHosts: Int?,
    val certNotAfter: Long,
    val fingerprint: String,
    val peers: List<Peer>,
    /** Pending handshakes for peers without an active tunnel (excludes rekeys). */
    val handshakes: List<PendingHandshake>,
    val stats: List<Pair<String, Long>>,
) {
    fun peerByAddr(addr: String): Peer? = peers.firstOrNull { addr in it.vpnAddrs }

    /** Formats [addr] as `"name (addr)"` if a known peer owns it, otherwise [addr]. */
    fun describe(addr: String): String = peerByAddr(addr)?.let { "${it.name} ($addr)" } ?: addr

    val rxBytes get() = peers.sumOf { it.rxBytes }
    val txBytes get() = peers.sumOf { it.txBytes }
    val rxRate get() = peers.sumOf { it.rxRate }
    val txRate get() = peers.sumOf { it.txRate }

    /** Computes per-peer byte rates relative to an earlier snapshot [base]; resets to 0 on counter drops or new peers. */
    fun withRates(base: NodeStatus?): NodeStatus {
        val dt = now - (base?.now ?: now)
        val old = if (dt > 0) base?.peers?.associateBy { it.fingerprint } else null
        return copy(
            peers = peers.map { p ->
                val o = old?.get(p.fingerprint)
                if (o == null || p.rxBytes < o.rxBytes || p.txBytes < o.txBytes) {
                    p.copy(rxRate = 0, txRate = 0)
                } else {
                    p.copy(rxRate = (p.rxBytes - o.rxBytes) * 1000 / dt, txRate = (p.txBytes - o.txBytes) * 1000 / dt)
                }
            },
        )
    }

    companion object {
        fun fromJson(json: String): NodeStatus {
            val o = JSONObject(json)
            val stats = o.optJSONObject("stats")
            return NodeStatus(
                now = o.getLong("now"),
                name = o.optString("name"),
                networkId = o.optString("network_id"),
                started = o.optLong("started"),
                version = o.optString("version"),
                networks = o.optJSONArray("networks")?.strings() ?: emptyList(),
                unsafeNetworks = o.optJSONArray("unsafe_networks")?.strings() ?: emptyList(),
                groups = o.optJSONArray("groups")?.strings() ?: emptyList(),
                dns = o.optStringOrNull("dns"),
                listen = o.optJSONArray("listen")?.strings() ?: emptyList(),
                lighthouses = o.optJSONArray("lighthouses")?.strings() ?: emptyList(),
                amLighthouse = o.optBoolean("am_lighthouse"),
                knownHosts = o.optLongOrNull("known_hosts")?.toInt(),
                certNotAfter = o.optLong("cert_not_after"),
                fingerprint = o.optString("fingerprint"),
                peers = o.getJSONArray("peers").objects().map(Peer::fromJson),
                handshakes = (o.optJSONArray("handshakes")?.objects() ?: emptyList())
                    .filter { !it.optBoolean("rekey") }
                    .map { h ->
                        PendingHandshake(h.getString("vpn_addr"), h.optLong("started"), h.optInt("attempts"))
                    },
                stats = stats?.keys()?.asSequence()?.sorted()?.map { it to stats.optLong(it) }?.toList()
                    ?: emptyList(),
            )
        }
    }
}

data class Peer(
    val name: String,
    val vpnAddrs: List<String>,
    val fingerprint: String,
    val groups: List<String>,
    val certNotAfter: Long,
    val ca: String?,
    val lighthouse: Boolean,
    /** Active underlay endpoint, or null when relayed. */
    val remote: String?,
    /** Relay peer's VPN address when [remote] is null. */
    val relay: String?,
    /** Path type: `on-link`, `private`, `public`, `relay`, or `none`. */
    val path: String,
    val relayingFor: List<String>,
    val latestHandshake: Long,
    val upSince: Long?,
    val lastRx: Long?,
    val lastTx: Long?,
    val initiator: Boolean,
    val fallbackPsk: Boolean,
    val sessions: Int,
    val rxBytes: Long,
    val rxPackets: Long,
    val txBytes: Long,
    val txPackets: Long,
    /** Computed byte rates (bytes/s) populated by [NodeStatus.withRates]; not serialized in JSON. */
    val rxRate: Long = 0,
    val txRate: Long = 0,
) {
    val direct get() = remote != null
    val reachable get() = remote != null || relay != null
    val onLink get() = path == "on-link"

    companion object {
        fun fromJson(o: JSONObject) = Peer(
            name = o.optString("name"),
            vpnAddrs = o.getJSONArray("vpn_addrs").strings(),
            fingerprint = o.optString("fingerprint"),
            groups = o.optJSONArray("groups")?.strings() ?: emptyList(),
            certNotAfter = o.optLong("cert_not_after"),
            ca = o.optStringOrNull("ca"),
            lighthouse = o.optBoolean("lighthouse"),
            remote = o.optStringOrNull("remote"),
            relay = o.optStringOrNull("relay"),
            path = o.optString("path"),
            relayingFor = o.optJSONArray("relaying_for")?.strings() ?: emptyList(),
            latestHandshake = o.optLong("latest_handshake"),
            upSince = o.optLongOrNull("up_since"),
            lastRx = o.optLongOrNull("last_rx"),
            lastTx = o.optLongOrNull("last_tx"),
            initiator = o.optBoolean("initiator"),
            fallbackPsk = o.optBoolean("fallback_psk"),
            sessions = o.optInt("sessions", 1),
            rxBytes = o.optLong("rx_bytes"),
            rxPackets = o.optLong("rx_packets"),
            txBytes = o.optLong("tx_bytes"),
            txPackets = o.optLong("tx_packets"),
        )
    }
}

/** A handshake to a peer we have no tunnel with yet. */
data class PendingHandshake(val vpnAddr: String, val started: Long, val attempts: Int)

/**
 * The node reaches someone: a peer it has a tunnel with and a path to, on
 * a phone first of all a lighthouse. Until then it is still connecting,
 * though its tunnel device is up. A lighthouse has no one to reach first.
 */
val NodeStatus.connected get() = amLighthouse || peers.any { it.reachable }

/** The peers in numbers. */
data class PeerSummary(val total: Int, val direct: Int, val relayed: Int)

fun summarize(peers: List<Peer>) = PeerSummary(
    total = peers.size,
    direct = peers.count { it.direct },
    relayed = peers.count { !it.direct && it.relay != null },
)

/** What is wrong with a running node, the cause of the others first. */
enum class Problem {
    CERT_EXPIRED,

    /** The phone has no network to reach anyone over. */
    NO_NETWORK,

    /** No tunnel with any of `lighthouse.hosts`: new peers cannot be found. */
    NO_LIGHTHOUSE,

    /** Nothing is broken yet: the certificate expires within [CERT_WARN_MS]. */
    CERT_EXPIRING,
}

/** How long before the certificate expires the app starts saying so. */
const val CERT_WARN_MS = 7 * 86_400_000L

/** How long a node may take to reach a lighthouse before that is a [Problem]. */
const val LIGHTHOUSE_GRACE_MS = 10_000L

/**
 * The running node in one line's worth of facts, for the main screen, the
 * notification and the Quick Settings tile.
 */
data class NodeHealth(
    val problem: Problem?,
    val peers: PeerSummary,
    /** Handshakes to peers without a tunnel yet. */
    val connecting: Int,
    /** Until the certificate expires; negative after. */
    val certLeft: Long,
)

/** [online]: the phone has a network (the service's view, see `VpnState.Status.online`). */
fun health(st: NodeStatus, online: Boolean): NodeHealth {
    val certLeft = st.certNotAfter - st.now
    val needsLighthouse = st.lighthouses.isNotEmpty() && !st.amLighthouse && st.peers.none { it.lighthouse }
    return NodeHealth(
        problem = when {
            certLeft <= 0 -> Problem.CERT_EXPIRED
            !online -> Problem.NO_NETWORK
            needsLighthouse && st.now - st.started > LIGHTHOUSE_GRACE_MS -> Problem.NO_LIGHTHOUSE
            certLeft < CERT_WARN_MS -> Problem.CERT_EXPIRING
            else -> null
        },
        peers = summarize(st.peers),
        connecting = st.handshakes.size,
        certLeft = certLeft,
    )
}

/** `1.21 MiB/s`; see [formatBytes]. */
fun formatRate(bytesPerSecond: Long): String = formatBytes(bytesPerSecond) + "/s"

/** `1.21 MiB`, binary units like `wg show`. */
fun formatBytes(n: Long): String {
    if (n < 1024) return "$n B"
    val units = listOf("KiB", "MiB", "GiB", "TiB")
    var v = n / 1024.0
    var u = 0
    while (v >= 1024 && u < units.size - 1) {
        v /= 1024
        u++
    }
    return String.format(java.util.Locale.ROOT, "%.2f %s", v, units[u])
}

/** A short duration: `now`, `12 s`, `3 min`, `2 h 5 min`, `3 d 4 h`. */
fun formatShort(millis: Long): String {
    val s = millis.coerceAtLeast(0) / 1000
    return when {
        s < 1 -> "now"
        s < 60 -> "$s s"
        s < 3600 -> "${s / 60} min"
        s < 86400 -> if ((s / 60) % 60 == 0L) "${s / 3600} h" else "${s / 3600} h ${(s / 60) % 60} min"
        else -> if ((s / 3600) % 24 == 0L) "${s / 86400} d" else "${s / 86400} d ${(s / 3600) % 24} h"
    }
}

/** How long ago [t] was at [now]: `12 s ago`, or `now`. */
fun formatAgo(now: Long, t: Long): String = formatShort(now - t).let { if (it == "now") it else "$it ago" }

/** Which apps use the VPN (`[android]` in the config). */
enum class SplitMode(val key: String) {
    /** Every app. */
    ALL("all"),

    /** Only the listed apps (`included_apps`). */
    INCLUDE("include"),

    /** Every app but the listed ones (`excluded_apps`). */
    EXCLUDE("exclude"),
}

/** The app lists of a config, as `Clawbula.splitApps` reports them. */
data class SplitApps(val mode: SplitMode, val apps: List<String>) {
    companion object {
        fun fromJson(json: String): SplitApps {
            val o = JSONObject(json)
            val key = o.getString("mode")
            return SplitApps(
                mode = SplitMode.entries.firstOrNull { it.key == key } ?: SplitMode.ALL,
                apps = o.getJSONArray("apps").strings(),
            )
        }
    }
}

/** The `VpnService.Builder` calls for the app lists, see [appRules]. */
data class AppRules(val allowed: List<String>, val disallowed: List<String>, val skipped: List<String>)

/**
 * The `VpnService.Builder` calls for the app lists: `addAllowedApplication`
 * for every installed included app, `addDisallowedApplication` for every
 * installed excluded one; packages that are not installed are skipped
 * (the Builder would throw). When no included app is installed, only
 * [self] is allowed: with no allowed app at all every app would use the
 * VPN, the opposite of the list. Our own traffic is fine either way, as the
 * node's sockets are protected.
 */
fun appRules(tun: TunConfig, self: String, installed: (String) -> Boolean): AppRules {
    val (inc, incMissing) = tun.includedApps.distinct().partition(installed)
    val (exc, excMissing) = tun.excludedApps.distinct().partition(installed)
    val allowed = if (tun.includedApps.isNotEmpty() && inc.isEmpty()) listOf(self) else inc
    return AppRules(allowed, exc, incMissing + excMissing)
}

/**
 * The installed packages of [tun]'s app lists with their uids ([uid]: null
 * when not installed). The VpnService.Builder turns the lists into uids
 * when the interface is built, so an interface stays right as long as this
 * map does: an app installed, uninstalled or reinstalled (a new uid) while
 * connected changes it, an update (same uid) does not.
 */
fun listedApps(tun: TunConfig, uid: (String) -> Int?): Map<String, Int> =
    (tun.includedApps + tun.excludedApps).distinct().mapNotNull { p -> uid(p)?.let { p to it } }.toMap()

/** Whether a package broadcast for [pkg] can change [listedApps]. */
fun isListedApp(tun: TunConfig, pkg: String?): Boolean =
    pkg != null && (pkg in tun.includedApps || pkg in tun.excludedApps)

/** `h:mm:ss`, with the days in front from one day on. */
fun formatUptime(millis: Long): String {
    val s = (millis / 1000).coerceAtLeast(0)
    val hms = String.format(java.util.Locale.ROOT, "%d:%02d:%02d", (s / 3600) % 24, (s / 60) % 60, s % 60)
    val days = s / 86400
    return when (days) {
        0L -> hms
        1L -> "1 day, " + hms
        else -> days.toString() + " days, " + hms
    }
}

private fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }

private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

private fun JSONObject.optStringOrNull(key: String): String? = if (isNull(key)) null else optString(key)

private fun JSONObject.optLongOrNull(key: String): Long? = if (isNull(key)) null else optLong(key)

/**
 * The underlay addresses to advertise, as the comma separated list
 * `Clawbula.setLocalAddrs` takes: loopback, link-local and duplicate
 * addresses dropped, zone ids stripped. Input is textual addresses (from
 * `LinkAddress.address.hostAddress`), optionally followed by `/prefix`
 * (`LinkAddress.prefixLength`), which is kept: the node uses it to tell
 * which peer addresses are on the same link.
 */
fun advertisedAddrs(addrs: Iterable<String>): String =
    addrs.map { entry ->
        val prefix = entry.substringAfter('/', "")
        val a = entry.substringBefore('/').substringBefore('%')
        if (prefix.isEmpty()) a else "$a/$prefix"
    }
        .filter { e ->
            val l = e.substringBefore('/').lowercase()
            !(l.startsWith("127.") || l == "::1" || l.startsWith("169.254.") ||
                l.startsWith("fe8") || l.startsWith("fe9") || l.startsWith("fea") || l.startsWith("feb"))
        }
        .distinct()
        .joinToString(",")

/** An IP prefix with its host bits cleared; [bits] is 32 or 128. */
data class Net(val value: BigInteger, val bits: Int, val len: Int) {
    private fun top(n: Int) = value.shiftRight(bits - n)

    fun contains(o: Net) = bits == o.bits && o.len >= len && o.top(len) == top(len)

    /** The address, for `VpnService.Builder` and `IpPrefix`. */
    fun inet(): InetAddress {
        val raw = value.toByteArray().takeLast(bits / 8)
        return InetAddress.getByAddress(ByteArray(bits / 8 - raw.size) + raw.toByteArray())
    }

    /** This prefix without [inner] (which it contains), in the fewest prefixes. */
    fun minus(inner: Net): List<Net> {
        val out = mutableListOf<Net>()
        var cur = this
        while (cur.len < inner.len) {
            val low = Net(cur.value, bits, cur.len + 1)
            val high = Net(cur.value.setBit(bits - cur.len - 1), bits, cur.len + 1)
            if (low.contains(inner)) {
                out.add(high)
                cur = low
            } else {
                out.add(low)
                cur = high
            }
        }
        return out
    }

    override fun toString() = "${inet().hostAddress}/$len"

    companion object {
        /** An IP literal with a prefix; null for anything else. */
        fun of(c: Cidr): Net? {
            val a = c.address.substringBefore('%')
            if (!a.contains(':') && !a.all { it.isDigit() || it == '.' }) return null
            val bytes = try {
                InetAddress.getByName(a).address
            } catch (e: Exception) {
                return null
            }
            val bits = bytes.size * 8
            if (c.prefix > bits) return null
            val host = BigInteger.ONE.shiftLeft(bits - c.prefix).subtract(BigInteger.ONE)
            return Net(BigInteger(1, bytes).andNot(host), bits, c.prefix)
        }
    }
}

/**
 * The routes of the VPN interface, and the LAN prefixes left outside it:
 * by `excludeRoute`, or already cut out of [routes] (before Android 13).
 */
data class VpnRoutes(val routes: List<Net>, val excluded: List<Net>)

/**
 * The ranges a full tunnel leaves outside, whatever network the phone is
 * on: the IPv4 private ranges plus multicast and reserved, and every IPv6
 * address outside global unicast `2000::/3` (ULA, link-local, multicast).
 * The same split as WireGuard's "Exclude private IPs" and WG Tunnel's
 * "Exclude LAN". Unsafe routes as specific as these or more still win.
 */
val LOCAL_RANGES: List<Cidr> = listOf(
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
    "::/3", "4000::/2", "8000::/1",
).map(Cidr::parse)

/**
 * Leaves [lans] (the app passes [LOCAL_RANGES]) outside the tunnel, like
 * the throw routes on Linux: a prefix strictly more specific than the longest
 * unsafe route containing it is excluded (an unsafe route equal to or more
 * specific than the LAN wins), never one inside the vpn networks or
 * `tun.routes`. The unsafe routes are the routes outside the vpn networks.
 * With [canExclude] (Android 13 and later) the routes stay and the LANs go
 * to `excludeRoute`; otherwise every unsafe route is replaced by its
 * complement of the LANs inside it.
 */
fun vpnRoutes(tun: TunConfig, lans: List<Cidr>, canExclude: Boolean): VpnRoutes {
    val own = tun.addresses.mapNotNull(Net::of)
    val all = tun.routes.mapNotNull(Net::of)
    val (keep, unsafe) = all.partition { r -> own.any { it.contains(r) } }
    val excluded = lans.mapNotNull(Net::of).distinct().filter { l ->
        val covering = unsafe.filter { it.contains(l) }.maxOfOrNull { it.len }
        covering != null && covering < l.len && (own + keep).none { it.contains(l) }
    }
    if (canExclude) return VpnRoutes(all, excluded)
    // Only a route strictly containing an excluded prefix loses it; a more
    // specific one (the home LAN's unsafe route inside 192.168.0.0/16) stays.
    val split = unsafe.flatMap { u ->
        excluded.filter { u.contains(it) && u != it }.fold(listOf(u)) { parts, l ->
            parts.flatMap { p ->
                when {
                    p.contains(l) && p != l -> p.minus(l)
                    l.contains(p) -> emptyList()
                    else -> listOf(p)
                }
            }
        }
    }
    return VpnRoutes((keep + split).distinct(), excluded)
}
