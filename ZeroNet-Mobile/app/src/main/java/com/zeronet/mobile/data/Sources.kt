package com.zeronet.mobile.data

import org.json.JSONArray
import org.json.JSONObject

/**
 * Community config feeds on GitHub, tiered by what measurement from inside
 * Iran showed (PLAN.md §3). Tier 0 is this project's own tested list. Tier 1
 * is fetched on every cold connect (when tier 0 was not enough) and is
 * small; tier 2 only when tier 1 did not yield enough working configs; tier 3
 * only when the user asks to search harder.
 */
data class FeedSource(
    val id: String,
    val name: String,
    val repo: String,
    val url: String,
    val tier: Int,
    /** Detached-signature URL (`<url>.sig`); set for the project's own signed list. */
    val sigUrl: String? = null,
    /**
     * Every URL the feed can be fetched from, in the order to try them:
     * [url] first, then mirrors that host the same file. A raw GitHub feed
     * is often refused from Iran while jsDelivr (a global CDN) is not, so
     * the core moves down the list when a fetch fails rather than losing the
     * feed. Empty for a source that only lives at [url].
     */
    val urls: List<String> = listOf(url),
) {
    fun toJson(): JSONObject = JSONObject().put("id", id).put("url", url).put("tier", tier)
        .apply {
            if (sigUrl != null) put("sig_url", sigUrl)
            if (urls.size > 1) put("urls", JSONArray(urls))
        }

    companion object {
        /** One feed, fetched from [url] and, failing that, from each of [mirrors]. */
        fun withFallbacks(id: String, name: String, repo: String, url: String, mirrors: List<String>, tier: Int): FeedSource =
            FeedSource(id, name, repo, url, tier, urls = (listOf(url) + mirrors).distinct())

        /**
         * Read a source from a request the app built with [toJson], or from
         * one an older app built without `urls` (which has only `url`).
         */
        fun fromJson(value: JSONObject): FeedSource? {
            val id = value.optString("id").takeIf { it.isNotEmpty() } ?: return null
            val url = value.optString("url").takeIf { it.isNotEmpty() } ?: return null
            val urls = value.optJSONArray("urls")?.let { a -> (0 until a.length()).map { a.optString(it) }.filter { it.isNotEmpty() } }
            return FeedSource(
                id = id,
                name = "",
                repo = "",
                url = url,
                tier = value.optInt("tier"),
                sigUrl = value.optString("sig_url").takeIf { it.isNotEmpty() },
                urls = urls?.takeIf { it.isNotEmpty() } ?: listOf(url),
            )
        }

        /** The same file on jsDelivr, which serves any public GitHub path. */
        internal fun mirror(repo: String, branch: String, path: String): String =
            "https://cdn.jsdelivr.net/gh/$repo@$branch/$path"
    }
}

object Sources {
    private const val RAW = "https://raw.githubusercontent.com"

    /** `$RAW/<repo>/<branch>/<path>`: the canonical address of a feed in a GitHub repository. */
    private fun raw(rest: String) = "$RAW/$rest"

    /**
     * Where a raw feed can be fetched, in order: raw.githubusercontent.com
     * first, then the same file on jsDelivr. jsDelivr is a global CDN that
     * refuses less often from Iran than the raw host does; a feed served from
     * it is the same bytes, so nothing but reachability changes.
     */
    private fun mirrorUrls(repo: String, branch: String, path: String): List<String> =
        listOf("$RAW/$repo/$branch/$path", FeedSource.mirror(repo, branch, path))

    val builtIn: List<FeedSource> = listOf(
        // Tested every two hours by the harvest workflow and published by
        // this project: only working, encrypted configs, a few hundred at
        // most. Tier 0, so the search tries it before any other feed and,
        // when it yields enough, never downloads the big ones. Served from
        // jsDelivr, which is often reachable when raw.githubusercontent.com
        // is not.
        FeedSource("zeronet", "ZeroNet verified", "ZeroNetTeam/Zray-Core", "https://cdn.jsdelivr.net/gh/ZeroNetTeam/Zray-Core@crowd-data/verified.txt", 0, "https://cdn.jsdelivr.net/gh/ZeroNetTeam/Zray-Core@crowd-data/verified.txt.sig"),
        // Tier 1: fetched on every cold search that tier 0 did not satisfy, so
        // the whole tier is kept near 90 KB gzipped (sizes noted below).
        FeedSource("sinavm", "SVM", "sinavm/SVM", raw("sinavm/SVM/main/lite/subscriptions/xray/base64/mix"), 1, urls = mirrorUrls("sinavm/SVM", "main", "lite/subscriptions/xray/base64/mix")),
        FeedSource("anonymou3", "Multi Proxy (tested)", "4n0nymou3/multi-proxy-config-fetcher", raw("4n0nymou3/multi-proxy-config-fetcher/main/configs/proxy_configs_tested.txt"), 1, urls = mirrorUrls("4n0nymou3/multi-proxy-config-fetcher", "main", "configs/proxy_configs_tested.txt")),
        // Speed-tested before publish: a few hundred proven servers, so a cold
        // search is likelier to find a fast one without downloading a big list.
        FeedSource("matin", "v2ray-configs (best tested)", "MatinGhanbari/v2ray-configs", raw("MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt"), 1, urls = mirrorUrls("MatinGhanbari/v2ray-configs", "main", "subscriptions/v2ray/super-sub.txt")),
        FeedSource("roosterkid", "OpenProxyList (hourly)", "roosterkid/openproxylist", raw("roosterkid/openproxylist/main/V2RAY_RAW.txt"), 1, urls = mirrorUrls("roosterkid/openproxylist", "main", "V2RAY_RAW.txt")),
        FeedSource("yebekhe", "vpn-fail", "yebekhe/vpn-fail", raw("yebekhe/vpn-fail/main/sub-link"), 1, urls = mirrorUrls("yebekhe/vpn-fail", "main", "sub-link")),
        FeedSource("mahdi0024", "ProxyCollector (Iran)", "Mahdi0024/ProxyCollector", raw("Mahdi0024/ProxyCollector/master/sub/proxies.txt"), 1, urls = mirrorUrls("Mahdi0024/ProxyCollector", "master", "sub/proxies.txt")),
        FeedSource("norouzi", "Iran configs (working)", "MrAbolfazlNorouzi/iran-configs", raw("MrAbolfazlNorouzi/iran-configs/main/configs/working-configs.txt"), 1, urls = mirrorUrls("MrAbolfazlNorouzi/iran-configs", "main", "configs/working-configs.txt")),
        // Configs that still pass on Irancell, which fails differently from the
        // fixed-line providers.
        FeedSource("irancell", "Irancell configs", "morteza-v2/free-v2ray-irancell-config", raw("morteza-v2/free-v2ray-irancell-config/main/Sub1.txt"), 1, urls = mirrorUrls("morteza-v2/free-v2ray-irancell-config", "main", "Sub1.txt")),
        // Tier 2: only when tier 1 fell short (~440 KB in total).
        FeedSource("limilco", "liMilCo", "liMilCo/v2r", raw("liMilCo/v2r/main/new_configs.txt"), 2, urls = mirrorUrls("liMilCo/v2r", "main", "new_configs.txt")),
        FeedSource("solvpn", "SolVPN (tested)", "SoliSpirit/SolVPN", raw("SoliSpirit/SolVPN/main/all_configs.txt"), 2, urls = mirrorUrls("SoliSpirit/SolVPN", "main", "all_configs.txt")),
        FeedSource("miladtahanian", "Config-Collector (Iran)", "miladtahanian/Config-Collector", raw("miladtahanian/Config-Collector/main/mixed_iran.txt"), 2, urls = mirrorUrls("miladtahanian/Config-Collector", "main", "mixed_iran.txt")),
        FeedSource("f0rc3run", "F0rc3Run", "F0rc3Run/F0rc3Run", raw("F0rc3Run/F0rc3Run/main/Best-Results/sub.txt"), 2, urls = mirrorUrls("F0rc3Run/F0rc3Run", "main", "Best-Results/sub.txt")),
        FeedSource("bahemmat", "V2ray-Collector (Iran)", "MohammadBahemmat/V2ray-Collector", raw("MohammadBahemmat/V2ray-Collector/main/all_servers.txt"), 2, urls = mirrorUrls("MohammadBahemmat/V2ray-Collector", "main", "all_servers.txt")),
        // Tier 3: only when asked to search harder (~820 KB in total). The
        // multi-megabyte aggregators are not here on purpose: the server-side
        // harvest tests them and their results reach the phone as tier 0.
        FeedSource("epodonios", "Epodonios", "Epodonios/v2ray-configs", raw("Epodonios/v2ray-configs/main/All_Configs_Sub.txt"), 3, urls = mirrorUrls("Epodonios/v2ray-configs", "main", "All_Configs_Sub.txt")),
        FeedSource("mahdibland", "V2RayAggregator (speed-tested)", "mahdibland/V2RayAggregator", raw("mahdibland/V2RayAggregator/master/sub/sub_merge.txt"), 3, urls = mirrorUrls("mahdibland/V2RayAggregator", "master", "sub/sub_merge.txt")),
        FeedSource("freedom", "Freedom-V2Ray", "MahanKenway/Freedom-V2Ray", raw("MahanKenway/Freedom-V2Ray/main/configs/mix.txt"), 3, urls = mirrorUrls("MahanKenway/Freedom-V2Ray", "main", "configs/mix.txt")),
        FeedSource("proxykma", "proxykma (Iran)", "amirkma/proxykma", raw("amirkma/proxykma/main/mix.txt"), 3, urls = mirrorUrls("amirkma/proxykma", "main", "mix.txt")),
        FeedSource("vpnclashfa", "VPNClashFa (Iran)", "10ium/VpnClashFaCollector", raw("10ium/VpnClashFaCollector/main/sub/all/mixed.txt"), 3, urls = mirrorUrls("10ium/VpnClashFaCollector", "main", "sub/all/mixed.txt")),
        FeedSource("autoaivpn", "AutoAiVPN (Iran)", "penhandev/AutoAiVPN", raw("penhandev/AutoAiVPN/main/iran.txt"), 3, urls = mirrorUrls("penhandev/AutoAiVPN", "main", "iran.txt")),
    )

    fun enabled(disabled: Set<String>, maxTier: Int = 3): List<FeedSource> =
        builtIn.filter { it.id !in disabled && it.tier <= maxTier }

    fun toJson(sources: List<FeedSource>): JSONArray = JSONArray().also { a -> sources.forEach { a.put(it.toJson()) } }
}
