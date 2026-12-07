package com.mrsobakin.clawbula

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ModelTest {
    @Test
    fun cidr() {
        assertEquals(Cidr("10.1.0.5", 16), Cidr.parse("10.1.0.5/16"))
        assertEquals(Cidr("fd00:1::", 64), Cidr.parse("fd00:1::/64"))
        assertEquals("fd00:1::/64", Cidr("fd00:1::", 64).toString())
        for (bad in listOf("10.0.0.1", "/24", "10.0.0.0/x", "10.0.0.0/-1")) {
            assertThrows(IllegalArgumentException::class.java) { Cidr.parse(bad) }
        }
    }

    // Matches JSON emitted by crates/jni tun_settings_json.
    @Test
    fun tunSettings() {
        val t = TunConfig.fromJson(
            """{"name":"phone","mtu":1280,"disabled":false,
               "addresses":["10.1.0.5/16","fd00:1::5/64"],
               "routes":["10.1.0.0/16","fd00:1::/64","192.168.50.0/24"]}""",
        )
        assertEquals("phone", t.name)
        assertEquals(1280, t.mtu)
        assertFalse(t.disabled)
        assertEquals(listOf(Cidr("10.1.0.5", 16), Cidr("fd00:1::5", 64)), t.addresses)
        assertEquals(
            listOf(Cidr("10.1.0.0", 16), Cidr("fd00:1::", 64), Cidr("192.168.50.0", 24)),
            t.routes,
        )
        // Identical settings must compare equal so reload reuses the TUN interface.
        assertEquals(t, TunConfig.fromJson(
            """{"routes":["10.1.0.0/16","fd00:1::/64","192.168.50.0/24"],"mtu":1280,
               "addresses":["10.1.0.5/16","fd00:1::5/64"],"name":"phone","disabled":false}""",
        ))
        assertThrows(Exception::class.java) { TunConfig.fromJson("""{"name":"x"}""") }
        // Changing DNS servers requires rebuilding the TUN interface.
        val dns = TunConfig.fromJson(
            """{"name":"phone","mtu":1280,"disabled":false,"addresses":["10.1.0.5/16"],"routes":[],
               "dns":["10.1.0.1","fd00:1::1"],"search_domains":["mynet.internal"]}""",
        )
        assertEquals(listOf("10.1.0.1", "fd00:1::1"), dns.dns)
        assertEquals(listOf("mynet.internal"), dns.searchDomains)
        assertEquals(emptyList<String>(), t.dns)
        assertNotEquals(dns, dns.copy(dns = emptyList()))
        // allow_ipv6 defaults to false and changes the builder, so the TUN too.
        assertFalse(t.allowIpv6)
        val v4 = TunConfig.fromJson(
            """{"name":"phone","mtu":1280,"disabled":false,"addresses":["10.1.0.5/16"],
               "routes":["10.1.0.0/16"],"allow_ipv6":true}""",
        )
        assertTrue(v4.allowIpv6)
        assertNotEquals(v4, v4.copy(allowIpv6 = false))
    }

    @Test
    fun tunProblems() {
        val ok = TunConfig("phone", 1280, false, listOf(Cidr("10.1.0.5", 16)), emptyList())
        assertNull(tunProblem(ok))
        val disabled = tunProblem(ok.copy(disabled = true))
        assertTrue(disabled!!.contains("tun.disabled"))
        assertTrue(tunProblem(ok.copy(addresses = emptyList()))!!.contains("no networks"))
        // tun.disabled takes precedence over missing addresses.
        assertEquals(disabled, tunProblem(ok.copy(disabled = true, addresses = emptyList())))
        // JSON shape when tun.disabled is true (addresses are empty).
        val json = TunConfig.fromJson("""{"name":"","mtu":1300,"disabled":true,"addresses":[],"routes":[]}""")
        assertEquals(disabled, tunProblem(json))
    }

    // Matches JSON emitted by `clawbula status` (crates/net/src/runtime/status.rs).
    @Test
    fun nodeStatus() {
        val st = NodeStatus.fromJson(
            """{"now":1760000000000,"name":"phone","fingerprint":"ab12","networks":["10.1.0.5/16"],
               "unsafe_networks":[],"groups":[],"cert_not_after":1790000000000,"network_id":"5d97b0a4",
               "am_lighthouse":false,"lighthouses":["10.1.0.1"],"known_hosts":null,
               "peers":[
                 {"name":"lh","vpn_addrs":["10.1.0.1"],"fingerprint":"cd34","groups":[],
                  "cert_not_after":1790000000000,"ca":"Example CA","lighthouse":true,
                  "remote":"203.0.113.10:443","relay":null,"path":"public","relaying_for":[],
                  "latest_handshake":1759999928000,"up_since":1759999400000,"last_rx":1759999997000,
                  "last_tx":1759999999000,"initiator":true,"fallback_psk":false,"sessions":1,
                  "rx_bytes":1268777,"rx_packets":900,"tx_bytes":348672,"tx_packets":800},
                 {"name":"nas","vpn_addrs":["10.1.0.9","fd00::9"],"fingerprint":"ef56","groups":["home"],
                  "cert_not_after":1760086400000,"ca":null,"lighthouse":false,
                  "remote":null,"relay":"10.1.0.1","path":"relay","relaying_for":[],
                  "latest_handshake":1759999995000,"up_since":null,"last_rx":null,"last_tx":null,
                  "initiator":false,"fallback_psk":true,"sessions":2,
                  "rx_bytes":0,"rx_packets":0,"tx_bytes":96,"tx_packets":1}],
               "handshakes":[{"vpn_addr":"10.1.0.20","started":1759999996000,"attempts":3,"rekey":false},
                             {"vpn_addr":"10.1.0.1","started":1759999999000,"attempts":1,"rekey":true}],
               "stats":{"tun_drops":2,"handshakes_completed":4},
               "device":null,"listen":["[::]:40000"],"dns":null,"started":1759990000000,"version":"0.1.0"}""",
        )
        assertEquals("phone", st.name)
        assertEquals("5d97b0a4", st.networkId)
        assertEquals(listOf("[::]:40000"), st.listen)
        assertNull(st.knownHosts)
        assertEquals(2, st.peers.size)
        val (lh, nas) = st.peers
        assertTrue(lh.lighthouse && lh.direct && lh.initiator)
        assertEquals("203.0.113.10:443", lh.remote)
        assertEquals("Example CA", lh.ca)
        assertEquals(1268777L, lh.rxBytes)
        assertEquals(1759999400000L, lh.upSince)
        assertFalse(nas.direct)
        assertNull(nas.remote)
        assertNull(nas.ca)
        assertNull(nas.lastRx)
        assertEquals("10.1.0.1", nas.relay)
        assertEquals(listOf("10.1.0.9", "fd00::9"), nas.vpnAddrs)
        assertTrue(nas.fallbackPsk)
        assertEquals(2, nas.sessions)
        assertEquals("lh (10.1.0.1)", st.describe("10.1.0.1"))
        assertEquals("10.1.0.99", st.describe("10.1.0.99"))
        assertEquals(1268777L, st.rxBytes)
        assertEquals(348672L + 96, st.txBytes)
        // Rekeys of established tunnels are excluded.
        assertEquals(listOf(PendingHandshake("10.1.0.20", 1759999996000, 3)), st.handshakes)
        assertEquals(listOf("handshakes_completed" to 4L, "tun_drops" to 2L), st.stats)
        assertEquals(PeerSummary(total = 2, direct = 1, relayed = 1), summarize(st.peers))
        assertEquals(listOf("10.1.0.5/16"), st.networks)
        assertEquals("0.1.0", st.version)
        assertEquals(1759990000000L, st.started)
        assertNull(st.dns)
        // A stale handle returns "null".
        assertThrows(Exception::class.java) { NodeStatus.fromJson("null") }

        // Rate calculation from previous snapshot; resets on counter drop or unknown peer.
        assertEquals(0L, st.withRates(null).rxRate)
        val later = st.copy(
            now = st.now + 2000,
            peers = listOf(lh.copy(rxBytes = lh.rxBytes + 4096, txBytes = lh.txBytes + 1000), nas.copy(txBytes = 0)),
        ).withRates(st)
        assertEquals(listOf(2048L, 0L), later.peers.map { it.rxRate })
        assertEquals(listOf(500L, 0L), later.peers.map { it.txRate })
        assertEquals(2048L, later.rxRate)
        assertEquals(0L, later.copy(peers = later.peers.map { it.copy(fingerprint = "new") }).withRates(st).rxRate)

        // Health problem priority (certificate here has ~1 year left).
        val ok = health(st, online = true)
        assertNull(ok.problem)
        assertEquals(PeerSummary(total = 2, direct = 1, relayed = 1), ok.peers)
        assertEquals(1, ok.connecting)
        assertEquals(Problem.NO_NETWORK, health(st, online = false).problem)
        val alone = st.copy(peers = listOf(nas))
        assertEquals(Problem.NO_LIGHTHOUSE, health(alone, online = true).problem)
        assertEquals(Problem.NO_NETWORK, health(alone, online = false).problem)
        // Grace period after startup; lighthouses and nodes without lighthouses skip NO_LIGHTHOUSE.
        assertNull(health(alone.copy(started = alone.now - LIGHTHOUSE_GRACE_MS), online = true).problem)
        assertNull(health(alone.copy(amLighthouse = true), online = true).problem)
        assertNull(health(alone.copy(lighthouses = emptyList()), online = true).problem)
        assertEquals(Problem.CERT_EXPIRING, health(st.copy(certNotAfter = st.now + CERT_WARN_MS - 1), online = true).problem)
        assertEquals(Problem.NO_LIGHTHOUSE, health(alone.copy(certNotAfter = st.now + 1), online = true).problem)
        assertEquals(Problem.CERT_EXPIRED, health(st.copy(certNotAfter = st.now), online = false).problem)

        // Connected requires a reachable peer (direct or relayed), or being a lighthouse.
        val none = st.copy(peers = emptyList())
        assertTrue(alone.connected)
        assertFalse(none.connected)
        assertFalse(alone.copy(peers = alone.peers.map { it.copy(remote = null, relay = null) }).connected)
        assertTrue(alone.copy(peers = alone.peers.map { it.copy(remote = null, relay = "10.77.0.1") }).connected)
        assertTrue(none.copy(amLighthouse = true).connected)
        val running = VpnState.Status(phase = VpnState.Phase.RUNNING)
        assertTrue(running.connected(st))
        assertFalse(running.connected(none))
        assertFalse(running.connected(null))
        assertFalse(VpnState.Status(phase = VpnState.Phase.STARTING).connected(st))
    }

    @Test
    fun formats() {
        assertEquals("0 B", formatBytes(0))
        assertEquals("1023 B", formatBytes(1023))
        assertEquals("1.00 KiB", formatBytes(1024))
        assertEquals("1.21 MiB", formatBytes(1268777))
        assertEquals("2.00 GiB", formatBytes(2L shl 30))
        assertEquals("now", formatShort(999))
        assertEquals("now", formatShort(-5))
        assertEquals("12 s", formatShort(12_000))
        assertEquals("3 min", formatShort(185_000))
        assertEquals("2 h", formatShort(7_200_000))
        assertEquals("2 h 5 min", formatShort(7_500_000))
        assertEquals("3 d", formatShort(3 * 86_400_000L))
        assertEquals("3 d 4 h", formatShort(3 * 86_400_000L + 4 * 3_600_000L))
        assertEquals("12 s ago", formatAgo(20_000, 8_000))
        assertEquals("now", formatAgo(20_000, 19_500))
    }

    @Test
    fun localAddrs() {
        assertEquals(
            "192.168.1.23,2001:db8::5,10.0.0.2",
            advertisedAddrs(
                listOf(
                    "192.168.1.23", "127.0.0.1", "::1", "fe80::1%wlan0", "169.254.3.3",
                    "2001:db8::5", "192.168.1.23", "10.0.0.2", "FEBF::2",
                ),
            ),
        )
        assertEquals(
            "192.168.1.23/24,2001:db8::5/64",
            advertisedAddrs(listOf("192.168.1.23/24", "fe80::1%wlan0/64", "2001:db8::5/64", "127.0.0.1/8")),
        )
        assertEquals("", advertisedAddrs(emptyList()))
    }

    private fun net(s: String) = Net.of(Cidr.parse(s))!!

    @Test
    fun nets() {
        assertEquals(net("10.1.0.0/16"), net("10.1.0.5/16"))
        assertEquals("10.1.0.0/16", net("10.1.0.5/16").toString())
        assertTrue(net("0.0.0.0/0").contains(net("192.168.1.0/24")))
        assertFalse(net("192.168.1.0/24").contains(net("0.0.0.0/0")))
        assertFalse(net("0.0.0.0/0").contains(net("fd00::/8")))
        assertTrue(net("::/0").contains(net("fd00::1/128")))
        assertEquals(128, net("fd00::1/64").bits)
        assertEquals(255.toByte(), net("255.255.255.255/32").inet().address[3])
        assertNull(Net.of(Cidr("example.com", 24)))
        assertNull(Net.of(Cidr("10.0.0.1", 33)))
        // 0.0.0.0/0 without 192.168.1.0/24: 24 prefixes that cover the rest.
        val rest = net("0.0.0.0/0").minus(net("192.168.1.0/24"))
        assertEquals(24, rest.size)
        assertTrue(rest.none { it.contains(net("192.168.1.7/32")) })
        for (a in listOf("192.168.0.1", "192.168.2.1", "10.0.0.1", "255.1.1.1", "0.0.0.1")) {
            assertEquals(a, 1, rest.count { it.contains(net("$a/32")) })
        }
    }

    @Test
    fun vpnRoutesLeaveLansOutside() {
        val tun = TunConfig(
            name = "", mtu = 1300, disabled = false,
            addresses = listOf(Cidr.parse("10.100.0.2/24"), Cidr.parse("fd00:100::2/64")),
            routes = listOf("10.100.0.0/24", "fd00:100::/64", "10.100.0.128/25", "0.0.0.0/0", "::/0", "192.168.50.0/24")
                .map(Cidr::parse),
        )
        val lans = listOf(
            "192.168.1.23/24", "2001:db8:1::5/64", "192.168.50.7/24", "192.168.50.7/28",
            "10.100.0.9/24", "192.168.1.24/24",
        ).map(Cidr::parse)
        // Android 13: the routes stay, the LANs are excluded; not the one
        // equal to an unsafe route, not the overlay.
        val r13 = vpnRoutes(tun, lans, canExclude = true)
        assertEquals(tun.routes.map { net(it.toString()) }, r13.routes)
        assertEquals(
            listOf(net("192.168.1.0/24"), net("2001:db8:1::/64"), net("192.168.50.0/28")),
            r13.excluded,
        )
        // Older: the unsafe routes become their complement.
        val old = vpnRoutes(tun, lans, canExclude = false)
        assertEquals(r13.excluded, old.excluded)
        for (keep in listOf("10.100.0.0/24", "fd00:100::/64", "10.100.0.128/25")) {
            assertTrue(keep, old.routes.contains(net(keep)))
        }
        fun routed(a: String) = old.routes.any { it.contains(net(a)) }
        for (a in listOf("1.1.1.1/32", "192.168.2.1/32", "192.168.50.99/32", "2001:db8:2::1/128", "10.100.0.5/32")) {
            assertTrue(a, routed(a))
        }
        for (a in listOf("192.168.1.1/32", "2001:db8:1::1/128", "192.168.50.3/32")) {
            assertFalse(a, routed(a))
        }
        assertFalse(old.routes.contains(net("0.0.0.0/0")))
        // Without unsafe routes nothing changes.
        val plain = tun.copy(routes = tun.routes.take(3))
        assertEquals(VpnRoutes(plain.routes.map { net(it.toString()) }, emptyList()), vpnRoutes(plain, lans, false))
    }

    @Test
    fun fullTunnelLeavesLocalRangesOutside() {
        val tun = TunConfig(
            name = "", mtu = 1300, disabled = false,
            addresses = listOf(Cidr.parse("10.42.0.2/16"), Cidr.parse("fd42::2/64")),
            routes = listOf("10.42.0.0/16", "fd42::/64", "0.0.0.0/0", "::/0", "192.168.1.0/24").map(Cidr::parse),
        )
        for (canExclude in listOf(true, false)) {
            val r = vpnRoutes(tun, LOCAL_RANGES, canExclude)
            fun routed(a: String): Boolean {
                val n = net(a)
                val inc = r.routes.filter { it.contains(n) }.maxOfOrNull { it.len } ?: return false
                val exc = r.excluded.filter { it.contains(n) }.maxOfOrNull { it.len } ?: return true
                return inc > exc
            }
            // The internet, the overlay and the home LAN's unsafe route go in.
            for (a in listOf("1.1.1.1/32", "2001:4860::8888/128", "10.42.0.9/32", "fd42::9/128", "192.168.1.5/32")) {
                assertTrue("$a canExclude=$canExclude", routed(a))
            }
            // Other private, ULA and link-local addresses stay out.
            for (a in listOf("192.168.0.1/32", "10.0.0.1/32", "172.16.5.5/32", "fd00::1/128", "fe80::1/128")) {
                assertFalse("$a canExclude=$canExclude", routed(a))
            }
        }
    }

    // crates/jni tun_settings adds the [android] lists.
    @Test
    fun splitApps() {
        val base = """{"name":"p","mtu":1300,"addresses":["10.1.0.5/16"],"routes":["10.1.0.0/16"]"""
        val t = TunConfig.fromJson("$base,\"included_apps\":[],\"excluded_apps\":[\"com.a\",\"com.b\"]}")
        assertEquals(emptyList<String>(), t.includedApps)
        assertEquals(listOf("com.a", "com.b"), t.excludedApps)
        // Missing [android] lists default to empty; changing the lists changes TUN settings.
        val none = TunConfig.fromJson("$base}")
        assertEquals(emptyList<String>(), none.excludedApps)
        assertFalse(t == none)

        assertEquals(SplitApps(SplitMode.EXCLUDE, listOf("com.a")), SplitApps.fromJson("""{"apps":["com.a"],"mode":"exclude"}"""))
        assertEquals(SplitApps(SplitMode.ALL, emptyList()), SplitApps.fromJson("""{"apps":[],"mode":"all"}"""))
        assertEquals(SplitMode.INCLUDE, SplitApps.fromJson("""{"apps":["x"],"mode":"include"}""").mode)
    }

    @Test
    fun appRules() {
        val installed = setOf("com.a", "com.b", "com.mrsobakin.clawbula")
        val tun = TunConfig("", 1300, false, emptyList(), emptyList())
        assertEquals(AppRules(emptyList(), emptyList(), emptyList()), appRules(tun, "com.mrsobakin.clawbula", installed::contains))
        assertEquals(
            AppRules(emptyList(), listOf("com.a"), listOf("com.gone")),
            appRules(tun.copy(excludedApps = listOf("com.a", "com.gone", "com.a")), "com.mrsobakin.clawbula", installed::contains),
        )
        assertEquals(
            AppRules(listOf("com.b"), emptyList(), listOf("com.gone")),
            appRules(tun.copy(includedApps = listOf("com.gone", "com.b")), "com.mrsobakin.clawbula", installed::contains),
        )
        // None of the included apps is installed: only our own app, not every app.
        assertEquals(
            AppRules(listOf("com.mrsobakin.clawbula"), emptyList(), listOf("com.gone")),
            appRules(tun.copy(includedApps = listOf("com.gone")), "com.mrsobakin.clawbula", installed::contains),
        )
    }

    @Test
    fun packageChanges() {
        val tun = TunConfig("", 1300, false, emptyList(), emptyList())
        val inc = tun.copy(includedApps = listOf("com.a", "com.b", "com.a"))
        val built = mapOf("com.a" to 10100)
        val uids = mutableMapOf("com.a" to 10100, "com.other" to 10200)
        assertEquals(built, listedApps(inc, uids::get))
        // Only broadcasts for listed packages are checked.
        assertTrue(isListedApp(inc, "com.b"))
        assertFalse(isListedApp(inc, "com.other"))
        assertFalse(isListedApp(inc, null))
        assertFalse(isListedApp(tun, "com.a"))
        assertTrue(isListedApp(tun.copy(excludedApps = listOf("com.x")), "com.x"))
        // An unlisted app installed: no rebuild.
        uids["com.new"] = 10300
        assertEquals(built, listedApps(inc, uids::get))
        // An included app installed after connecting: rebuild.
        uids["com.b"] = 10400
        assertNotEquals(built, listedApps(inc, uids::get))
        uids.remove("com.b")
        // Updated in place (same uid): no rebuild.
        assertEquals(built, listedApps(inc, uids::get))
        // Uninstalled, or reinstalled with a new uid: rebuild.
        uids.remove("com.a")
        assertEquals(emptyMap<String, Int>(), listedApps(inc, uids::get))
        uids["com.a"] = 10500
        assertNotEquals(built, listedApps(inc, uids::get))
        // The excluded list likewise.
        val exc = tun.copy(excludedApps = listOf("com.x"))
        assertEquals(emptyMap<String, Int>(), listedApps(exc, uids::get))
        uids["com.x"] = 10600
        assertEquals(mapOf("com.x" to 10600), listedApps(exc, uids::get))
    }

    @Test
    fun uptime() {
        assertEquals("0:00:00", formatUptime(-5))
        assertEquals("0:00:59", formatUptime(59_999))
        assertEquals("1:01:01", formatUptime(3_661_000))
        assertEquals("1 day, 0:00:01", formatUptime(86_401_000))
        assertEquals("3 days, 23:59:59", formatUptime(4 * 86_400_000L - 1000))
    }
}
