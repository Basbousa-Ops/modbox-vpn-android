package com.modbox.vpn.core

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.BuildConfig
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.AiChatMessage
import com.modbox.vpn.model.AiSettings
import com.modbox.vpn.model.AiToolCallRecord
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.WebsiteRule
import com.modbox.vpn.vpn.ModBoxVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

object AiAssistantEngine {
    private const val MAX_TOOL_ITERATIONS = 8
    private const val CONNECT_TIMEOUT_MS = 20_000
    private const val READ_TIMEOUT_MS = 65_000

    private val gson: Gson = Gson()
    private val prettyGson: Gson = GsonBuilder().setPrettyPrinting().create()

    private data class ParsedToolCall(
        val id: String,
        val name: String,
        val arguments: JsonObject
    )

    private data class LlmTurnResponse(
        val text: String,
        val toolCalls: List<ParsedToolCall>,
        val rawAssistantBlock: JsonElement? = null
    )

    private data class HttpResponse(
        val code: Int,
        val body: String,
        val routedViaVpn: Boolean
    )

    private class HttpStatusException(
        val code: Int,
        val responseBody: String,
        override val message: String
    ) : Exception(message)

    fun isLocalOrPrivateHost(rawHost: String?): Boolean {
        val host = (rawHost ?: "").trim().trim('[', ']').lowercase()
        if (host.isEmpty()) return true
        if (host == "localhost" || host == "::1" || host == "0.0.0.0" ||
            host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".internal")
        ) {
            return true
        }
        val parts = host.split('.')
        if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
            val a = parts[0].toInt()
            val b = parts[1].toInt()
            if (a == 127 || a == 10 || a == 0) return true
            if (a == 192 && b == 168) return true
            if (a == 169 && b == 254) return true
            if (a == 172 && b in 16..31) return true
        }
        if (host.contains(':')) {
            if (host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) return true
        }
        return false
    }

    fun normalizeChatUrl(rawEndpoint: String, apiFormat: String, model: String = ""): String {
        val trimmed = rawEndpoint.trim()
        if (trimmed.isEmpty()) throw IllegalArgumentException("Endpoint URL is empty.")
        val withScheme = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            trimmed
        } else {
            "https://$trimmed"
        }
        val uri = URI(withScheme)
        val rawPath = (uri.rawPath ?: "").trimEnd('/')
        val querySuffix = uri.rawQuery?.takeIf { it.isNotEmpty() }?.let { "?$it" } ?: ""
        val baseOrigin = buildString {
            append(uri.scheme.lowercase())
            append("://")
            append(uri.rawAuthority ?: throw IllegalArgumentException("Invalid endpoint host."))
        }

        return when (apiFormat.trim().lowercase()) {
            "anthropic" -> {
                val path = when {
                    rawPath.endsWith("/messages", true) -> rawPath
                    rawPath.endsWith("/v1", true) -> "$rawPath/messages"
                    rawPath.isEmpty() -> "/v1/messages"
                    else -> "$rawPath/v1/messages"
                }
                "$baseOrigin$path$querySuffix"
            }
            "gemini" -> {
                val cleanModel = model.trim().removePrefix("models/").ifEmpty { "gemini-2.0-flash" }
                val replacedPath = rawPath.replace("{model}", cleanModel)
                val path = when {
                    replacedPath.contains(":generateContent", true) -> replacedPath
                    replacedPath.endsWith("/models", true) -> "$replacedPath/$cleanModel:generateContent"
                    replacedPath.endsWith("/models/$cleanModel", true) -> "$replacedPath:generateContent"
                    replacedPath.endsWith("/v1beta", true) || replacedPath.endsWith("/v1", true) ->
                        "$replacedPath/models/$cleanModel:generateContent"
                    replacedPath.isEmpty() -> "/v1beta/models/$cleanModel:generateContent"
                    else -> "$replacedPath/v1beta/models/$cleanModel:generateContent"
                }
                "$baseOrigin$path$querySuffix"
            }
            else -> {
                val path = when {
                    rawPath.endsWith("/chat/completions", true) -> rawPath
                    rawPath.isEmpty() -> "/v1/chat/completions"
                    else -> "$rawPath/chat/completions"
                }
                "$baseOrigin$path$querySuffix"
            }
        }
    }

    fun normalizeModelsUrl(rawEndpoint: String, apiFormat: String): String {
        val trimmed = rawEndpoint.trim()
        if (trimmed.isEmpty()) throw IllegalArgumentException("Endpoint URL is empty.")
        val withScheme = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            trimmed
        } else {
            "https://$trimmed"
        }
        val uri = URI(withScheme)
        val rawPath = (uri.rawPath ?: "").trimEnd('/')
        val querySuffix = uri.rawQuery?.takeIf { it.isNotEmpty() }?.let { "?$it" } ?: ""
        val baseOrigin = buildString {
            append(uri.scheme.lowercase())
            append("://")
            append(uri.rawAuthority ?: throw IllegalArgumentException("Invalid endpoint host."))
        }

        return when (apiFormat.trim().lowercase()) {
            "anthropic" -> {
                val path = when {
                    rawPath.endsWith("/models", true) -> rawPath
                    rawPath.endsWith("/messages", true) -> rawPath.dropLast("/messages".length) + "/models"
                    rawPath.endsWith("/v1", true) -> "$rawPath/models"
                    rawPath.isEmpty() -> "/v1/models"
                    else -> "$rawPath/v1/models"
                }
                "$baseOrigin$path$querySuffix"
            }
            "gemini" -> {
                val stripped = if (rawPath.contains(":generateContent", true)) {
                    rawPath.substringBeforeLast('/')
                } else {
                    rawPath
                }
                val path = when {
                    stripped.endsWith("/models", true) -> stripped
                    stripped.contains("/models/", true) -> stripped.substringBefore("/models/") + "/models"
                    stripped.endsWith("/v1beta", true) || stripped.endsWith("/v1", true) -> "$stripped/models"
                    stripped.isEmpty() -> "/v1beta/models"
                    else -> "$stripped/v1beta/models"
                }
                "$baseOrigin$path$querySuffix"
            }
            else -> {
                val path = when {
                    rawPath.endsWith("/models", true) -> rawPath
                    rawPath.endsWith("/chat/completions", true) -> rawPath.dropLast("/chat/completions".length) + "/models"
                    rawPath.isEmpty() -> "/v1/models"
                    else -> "$rawPath/models"
                }
                "$baseOrigin$path$querySuffix"
            }
        }
    }

    private fun parseCustomHeaders(customHeadersJson: String): Map<String, String> {
        val trimmed = customHeadersJson.trim()
        if (trimmed.isEmpty()) return emptyMap()
        val elem = try {
            JsonParser.parseString(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("Extra Headers JSON is invalid: ${e.message}")
        }
        if (!elem.isJsonObject) {
            throw IllegalArgumentException("Extra Headers must be a JSON object (e.g. {\"X-Title\":\"ModBox\"}).")
        }
        val out = LinkedHashMap<String, String>()
        for ((k, v) in elem.asJsonObject.entrySet()) {
            val key = k.trim()
            if (key.isEmpty() || v == null || v.isJsonNull) continue
            val value = if (v.isJsonPrimitive) v.asString else gson.toJson(v)
            out[key] = value
        }
        return out
    }

    private fun executeHttp(
        urlStr: String,
        method: String,
        settings: AiSettings,
        jsonBody: String? = null,
        connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
        readTimeoutMs: Int = READ_TIMEOUT_MS
    ): HttpResponse {
        val url = URL(urlStr)
        val vpnConnected = AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED
        val shouldProxy = settings.routeViaVpn && vpnConnected && !isLocalOrPrivateHost(url.host)
        val mixedPort = AppRepository.engineSettings.value.mixedPort

        var routedViaVpn = false
        val conn: HttpURLConnection = if (shouldProxy) {
            try {
                val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort))
                routedViaVpn = true
                url.openConnection(proxy) as HttpURLConnection
            } catch (_: Exception) {
                routedViaVpn = false
                url.openConnection() as HttpURLConnection
            }
        } else {
            url.openConnection() as HttpURLConnection
        }

        conn.requestMethod = method
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        conn.setRequestProperty("User-Agent", "ModBoxVPN/${BuildConfig.VERSION_NAME} Android AI")
        conn.setRequestProperty("Accept", "application/json")

        val format = settings.apiFormat.trim().lowercase()
        val apiKey = settings.apiKey.trim()
        if (apiKey.isNotEmpty()) {
            when (format) {
                "anthropic" -> conn.setRequestProperty("x-api-key", apiKey)
                "gemini" -> conn.setRequestProperty("x-goog-api-key", apiKey)
                else -> conn.setRequestProperty("Authorization", "Bearer $apiKey")
            }
        }
        if (format == "anthropic") {
            conn.setRequestProperty("anthropic-version", "2023-06-01")
        }

        for ((k, v) in parseCustomHeaders(settings.customHeadersJson)) {
            conn.setRequestProperty(k, v)
        }

        if (jsonBody != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            val bytes = jsonBody.toByteArray(Charsets.UTF_8)
            conn.outputStream.use { out -> out.write(bytes) }
        }

        return try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            HttpResponse(code = code, body = body, routedViaVpn = routedViaVpn)
        } finally {
            conn.disconnect()
        }
    }

    private fun extractHttpErrorMessage(code: Int, body: String): String {
        val snippet = try {
            val elem = JsonParser.parseString(body)
            if (elem.isJsonObject) {
                val obj = elem.asJsonObject
                val errElem = obj.get("error")
                when {
                    errElem != null && errElem.isJsonObject ->
                        errElem.asJsonObject.get("message")?.asString
                            ?: errElem.asJsonObject.get("type")?.asString
                    errElem != null && errElem.isJsonPrimitive -> errElem.asString
                    obj.get("message")?.isJsonPrimitive == true -> obj.get("message").asString
                    obj.get("detail")?.isJsonPrimitive == true -> obj.get("detail").asString
                    else -> null
                }
            } else null
        } catch (_: Exception) {
            null
        }
        val clean = (snippet ?: body.trim()).replace(Regex("\\s+"), " ").take(260)
        return if (clean.isNotEmpty()) "HTTP $code: $clean" else "HTTP $code"
    }

    suspend fun fetchModels(settings: AiSettings): Result<List<String>> = withContext(Dispatchers.IO) {
        runCatching {
            if (settings.endpointUrl.isBlank()) {
                throw IllegalArgumentException("Enter an Endpoint URL first.")
            }
            val format = settings.apiFormat.trim().lowercase()
            val modelsUrl = normalizeModelsUrl(settings.endpointUrl, format)
            val resp = executeHttp(modelsUrl, "GET", settings, connectTimeoutMs = 15_000, readTimeoutMs = 20_000)

            val parsedModels = if (resp.code in 200..299) {
                parseModelsList(resp.body, format)
            } else if (format == "openai" && resp.code == 404) {
                // Fallback for bare Ollama endpoints (/api/tags)
                val uri = URI(modelsUrl)
                val ollamaUrl = "${uri.scheme}://${uri.rawAuthority}/api/tags"
                val alt = executeHttp(ollamaUrl, "GET", settings, connectTimeoutMs = 10_000, readTimeoutMs = 15_000)
                if (alt.code in 200..299) {
                    parseModelsList(alt.body, "ollama")
                } else {
                    throw HttpStatusException(resp.code, resp.body, extractHttpErrorMessage(resp.code, resp.body))
                }
            } else {
                throw HttpStatusException(resp.code, resp.body, extractHttpErrorMessage(resp.code, resp.body))
            }

            parsedModels.distinct()
        }
    }

    private fun parseModelsList(body: String, format: String): List<String> {
        val elem = JsonParser.parseString(body)
        val out = mutableListOf<String>()
        when {
            elem.isJsonArray -> {
                elem.asJsonArray.forEach { item ->
                    when {
                        item.isJsonPrimitive -> out.add(item.asString)
                        item.isJsonObject -> {
                            val obj = item.asJsonObject
                            val id = obj.get("id")?.takeIf { it.isJsonPrimitive }?.asString
                                ?: obj.get("name")?.takeIf { it.isJsonPrimitive }?.asString
                            if (!id.isNullOrBlank()) out.add(id.removePrefix("models/"))
                        }
                    }
                }
            }
            elem.isJsonObject -> {
                val root = elem.asJsonObject
                val arr = when {
                    root.get("data")?.isJsonArray == true -> root.getAsJsonArray("data")
                    root.get("models")?.isJsonArray == true -> root.getAsJsonArray("models")
                    else -> null
                }
                arr?.forEach { item ->
                    if (item.isJsonObject) {
                        val obj = item.asJsonObject
                        if (format == "gemini" && obj.get("supportedGenerationMethods")?.isJsonArray == true) {
                            val methods = obj.getAsJsonArray("supportedGenerationMethods")
                                .mapNotNull { if (it.isJsonPrimitive) it.asString else null }
                            if ("generateContent" !in methods) return@forEach
                        }
                        val id = obj.get("id")?.takeIf { it.isJsonPrimitive }?.asString
                            ?: obj.get("name")?.takeIf { it.isJsonPrimitive }?.asString
                        if (!id.isNullOrBlank()) {
                            out.add(if (format == "gemini") id.removePrefix("models/") else id)
                        }
                    } else if (item.isJsonPrimitive) {
                        out.add(item.asString)
                    }
                }
            }
        }
        return out.map { it.trim() }.filter { it.isNotEmpty() }
    }

    suspend fun testConnection(settings: AiSettings): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (settings.endpointUrl.isBlank()) {
                throw IllegalArgumentException("Enter an Endpoint URL first.")
            }
            parseCustomHeaders(settings.customHeadersJson)
            val format = settings.apiFormat.trim().lowercase()

            if (settings.model.isNotBlank()) {
                val probeSettings = settings.copy(maxTokens = 32, temperature = 0.0)
                val (turn, routedViaVpn) = callSingleProbe(probeSettings)
                val routeTag = if (routedViaVpn) "via VPN proxy" else "direct"
                val reply = turn.text.trim().replace(Regex("\\s+"), " ").take(80).ifEmpty { "OK" }
                "Connected to ${settings.model} ($routeTag) — \"$reply\""
            } else {
                val models = fetchModels(settings).getOrThrow()
                if (models.isNotEmpty()) {
                    val sample = models.take(3).joinToString(", ")
                    "Endpoint reachable (${models.size} model(s) found: $sample). Pick a model and Save."
                } else {
                    "Endpoint reachable ($format), 0 models listed. Enter a model name manually and Save."
                }
            }
        }
    }

    private fun callSingleProbe(settings: AiSettings): Pair<LlmTurnResponse, Boolean> {
        val format = settings.apiFormat.trim().lowercase()
        val url = normalizeChatUrl(settings.endpointUrl, format, settings.model)
        val payload = when (format) {
            "anthropic" -> JsonObject().apply {
                addProperty("model", settings.model.trim())
                addProperty("max_tokens", 32)
                add("messages", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("role", "user")
                        addProperty("content", "Reply with the single word OK.")
                    })
                })
            }
            "gemini" -> JsonObject().apply {
                add("contents", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("role", "user")
                        add("parts", JsonArray().apply {
                            add(JsonObject().apply { addProperty("text", "Reply with the single word OK.") })
                        })
                    })
                })
                add("generationConfig", JsonObject().apply {
                    addProperty("maxOutputTokens", 32)
                    addProperty("temperature", 0.0)
                })
            }
            else -> JsonObject().apply {
                addProperty("model", settings.model.trim())
                addProperty("max_tokens", 32)
                addProperty("temperature", 0.0)
                add("messages", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("role", "user")
                        addProperty("content", "Reply with the single word OK.")
                    })
                })
            }
        }
        val resp = executeHttp(url, "POST", settings, gson.toJson(payload), connectTimeoutMs = 15_000, readTimeoutMs = 25_000)
        if (resp.code !in 200..299) {
            throw HttpStatusException(resp.code, resp.body, extractHttpErrorMessage(resp.code, resp.body))
        }
        val parsed = when (format) {
            "anthropic" -> parseAnthropicResponse(resp.body)
            "gemini" -> parseGeminiResponse(resp.body)
            else -> parseOpenAiResponse(resp.body)
        }
        return parsed to resp.routedViaVpn
    }

    suspend fun sendMessage(
        context: Context,
        userText: String,
        onToolProgress: ((String) -> Unit)? = null
    ): Result<AiChatMessage> = withContext(Dispatchers.IO) {
        val cleanText = userText.trim()
        if (cleanText.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("Message cannot be empty."))
        }
        val settings = AppRepository.aiSettings.value
        if (settings.endpointUrl.isBlank()) {
            return@withContext Result.failure(IllegalStateException("Configure your AI Endpoint URL first."))
        }
        if (settings.model.isBlank()) {
            return@withContext Result.failure(IllegalStateException("Select or enter a Model name in Endpoint settings first."))
        }

        val appContext = context.applicationContext
        val historyBefore = AppRepository.aiMessages.value.takeLast(14)
        val userMsg = AiChatMessage(role = "user", content = cleanText)
        AppRepository.appendAiMessage(userMsg)

        runCatching {
            parseCustomHeaders(settings.customHeadersJson)
            val format = settings.apiFormat.trim().lowercase()
            val executedTools = mutableListOf<AiToolCallRecord>()
            val baseSystemPrompt = buildSystemPrompt(settings)

            withContext(Dispatchers.Main) {
                onToolProgress?.invoke("Thinking...")
            }

            val finalText = when (format) {
                "anthropic" -> runAnthropicLoop(appContext, settings, baseSystemPrompt, historyBefore, cleanText, executedTools, onToolProgress)
                "gemini" -> runGeminiLoop(appContext, settings, baseSystemPrompt, historyBefore, cleanText, executedTools, onToolProgress)
                else -> runOpenAiLoop(appContext, settings, baseSystemPrompt, historyBefore, cleanText, executedTools, onToolProgress)
            }

            val assistantMsg = AiChatMessage(
                role = "assistant",
                content = finalText.trim().ifEmpty { "Done." },
                toolCalls = executedTools
            )
            AppRepository.appendAiMessage(assistantMsg)
            AppRepository.addLog(
                "AI",
                "Assistant replied (${settings.model}, ${executedTools.size} tool action(s))."
            )
            assistantMsg
        }.onFailure { e ->
            AppRepository.addLog("AI", "AI request failed: ${e.message}")
        }
    }

    private fun buildSystemPrompt(settings: AiSettings): String {
        val vpn = AppRepository.vpnState.value
        val selected = AppRepository.getSelectedProfile()
        val store = AppRepository.profilesStore.value
        val split = AppRepository.splitTunnel.value
        val eng = AppRepository.engineSettings.value
        val resolvedWarp = AppRepository.resolveWarpProfile(eng, store.profiles)
        return buildString {
            appendLine("You are the built-in ModBox VPN Android AI Assistant with full read and write/control access to the app via tools.")
            appendLine("Key guidelines:")
            appendLine("1. Always inspect live state with tools before assuming profile IDs, package names, rules, or settings.")
            appendLine("2. You can inspect and modify everything: VPN connection state, server profiles (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, SSH + HTTP/SOCKS/Payload `_proxy`), Cloudflare WARP free generation (`generate_cloudflare_warp` with clean EU endpoints), Global WARP Chaining & Clean-Exit Guard (`set_warp_chain`, `warpChainEnabled`/`warpProfileId`/`warpCleanMode` = `google_ai`|`google_all`|`off`), live chain cleanliness diagnostics (`check_chain_health`), WARP endpoint switching (`switch_warp_endpoint`), per-profile multi-hop proxy chaining (`_chain.detour_profile_id` via `upsert_profile`), engine settings (DNS, MTU, QUIC/IPv6/LAN bypass, uTLS fingerprint, global speed cap), split tunnel modes & rules, feature modules, live logs, and rule-set updates.")
            appendLine("3. Android Split Tunneling supports routing Websites, Domains, IP/CIDRs, and Geosite/GeoIP Rule-Sets (`geosite:...`, `geoip:...`) to `direct`, `proxy`, `block`, `mode`, or `profile` (another saved server config via `target_profile_id`, such as a chained Cloudflare WARP config for chatgpt.com / google.com / geosite:openai).")
            appendLine("4. If the user asks to change settings, rules, or servers while VPN is CONNECTED, apply the change via the appropriate tool; if a tunnel rebuild is needed to take effect, either call `vpn_control(action=\"reconnect\")` if they asked to apply it live, or let them know they can tap Apply & Reconnect.")
            appendLine("5. Keep responses concise, helpful, and well-structured.")
            appendLine(
                "Current quick status: VPN=${vpn.phase}, selectedProfile=${selected?.let { "${it.name} (${it.protocol}, id=${it.id})" } ?: "none"}, " +
                    "savedProfiles=${store.profiles.size}, warpChain=${if (eng.warpChainEnabled) "ON (${resolvedWarp?.name ?: "none"})" else "OFF"}, " +
                    "warpCleanMode=${eng.warpCleanMode}, " +
                    "splitMode=${split.mode}, websiteRules=${split.websites.size}, appPackages=${split.appPackages.size}."
            )
            if (settings.systemPrompt.isNotBlank()) {
                appendLine()
                appendLine("User Custom Instructions:")
                appendLine(settings.systemPrompt.trim())
            }
        }.trim()
    }

    private fun buildPromptFallbackInstructions(): String = buildString {
        appendLine()
        appendLine("TOOL CALLING FORMAT (Native function calling unavailable on this endpoint):")
        appendLine("Whenever you need to inspect or modify ModBox VPN, output one or more fenced blocks in this exact format and wait for `[Tool Results]`:")
        appendLine("```tool_call")
        appendLine("{\"name\": \"tool_name\", \"arguments\": {\"key\": \"value\"}}")
        appendLine("```")
        appendLine("Available tools:")
        for (spec in toolDeclarations) {
            appendLine("- ${spec.name}: ${spec.description} | params=${gson.toJson(spec.parameters)}")
        }
    }

    private fun parsePromptFallbackToolCalls(text: String): List<ParsedToolCall> {
        val knownNames = toolDeclarations.map { it.name }.toSet()
        val results = mutableListOf<ParsedToolCall>()
        val regex = Regex("```(?:tool_call|json)?\\s*([\\s\\S]*?)```", RegexOption.IGNORE_CASE)
        for (match in regex.findAll(text)) {
            val raw = match.groupValues[1].trim()
            if (!raw.startsWith("{")) continue
            try {
                val obj = JsonParser.parseString(raw).takeIf { it.isJsonObject }?.asJsonObject ?: continue
                val name = obj.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: continue
                if (name !in knownNames) continue
                val argsElem = obj.get("arguments") ?: obj.get("parameters") ?: obj.get("args")
                val argsObj = when {
                    argsElem == null || argsElem.isJsonNull -> JsonObject()
                    argsElem.isJsonObject -> argsElem.asJsonObject
                    argsElem.isJsonPrimitive && argsElem.asString.trim().startsWith("{") ->
                        JsonParser.parseString(argsElem.asString).asJsonObject
                    else -> JsonObject()
                }
                results.add(
                    ParsedToolCall(
                        id = "prompt_call_${UUID.randomUUID().toString().take(8)}",
                        name = name,
                        arguments = argsObj
                    )
                )
            } catch (_: Exception) {
            }
        }
        return results
    }

    private fun stripPromptToolBlocks(text: String): String =
        text.replace(Regex("```tool_call\\s*[\\s\\S]*?```", RegexOption.IGNORE_CASE), "").trim()

    // =========================================================================
    // OpenAI-Compatible Loop (OpenAI, OpenRouter, DeepSeek, Groq, Ollama, etc.)
    // =========================================================================
    private suspend fun runOpenAiLoop(
        context: Context,
        settings: AiSettings,
        baseSystemPrompt: String,
        historyBefore: List<AiChatMessage>,
        userText: String,
        executedTools: MutableList<AiToolCallRecord>,
        onToolProgress: ((String) -> Unit)?
    ): String {
        val url = normalizeChatUrl(settings.endpointUrl, "openai", settings.model)
        var usePromptTools = false

        fun buildBaseMessages(promptTools: Boolean): JsonArray {
            val sysText = if (promptTools) baseSystemPrompt + "\n" + buildPromptFallbackInstructions() else baseSystemPrompt
            return JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("role", "system")
                    addProperty("content", sysText)
                })
                for (m in historyBefore) {
                    if (m.role in setOf("user", "assistant") && m.content.isNotBlank()) {
                        add(JsonObject().apply {
                            addProperty("role", m.role)
                            addProperty("content", m.content)
                        })
                    }
                }
                add(JsonObject().apply {
                    addProperty("role", "user")
                    addProperty("content", userText)
                })
            }
        }

        var messages = buildBaseMessages(promptTools = false)
        var lastText = ""

        for (iter in 0 until MAX_TOOL_ITERATIONS) {
            val payload = JsonObject().apply {
                addProperty("model", settings.model.trim())
                add("messages", messages)
                addProperty("temperature", settings.temperature)
                addProperty("max_tokens", settings.maxTokens)
                if (!usePromptTools) {
                    add("tools", buildOpenAiToolsSchema())
                    addProperty("tool_choice", "auto")
                }
            }

            val resp = executeHttp(url, "POST", settings, gson.toJson(payload))
            if (resp.code !in 200..299) {
                if (!usePromptTools && resp.code in setOf(400, 404, 422, 500, 501)) {
                    usePromptTools = true
                    messages = buildBaseMessages(promptTools = true)
                    AppRepository.addLog("AI", "Endpoint rejected native tools (HTTP ${resp.code}); retrying with prompt tool-calling fallback.")
                    continue
                }
                throw HttpStatusException(resp.code, resp.body, extractHttpErrorMessage(resp.code, resp.body))
            }

            val turn = parseOpenAiResponse(resp.body)
            val effectiveCalls = turn.toolCalls.ifEmpty { parsePromptFallbackToolCalls(turn.text) }
            lastText = stripPromptToolBlocks(turn.text)

            if (effectiveCalls.isEmpty()) {
                return lastText
            }

            if (turn.toolCalls.isNotEmpty() && !usePromptTools && turn.rawAssistantBlock != null) {
                messages.add(turn.rawAssistantBlock)
                for (call in effectiveCalls) {
                    val resultJson = invokeToolWithProgress(context, call, executedTools, onToolProgress)
                    messages.add(JsonObject().apply {
                        addProperty("role", "tool")
                        addProperty("tool_call_id", call.id)
                        addProperty("name", call.name)
                        addProperty("content", resultJson)
                    })
                }
            } else {
                messages.add(JsonObject().apply {
                    addProperty("role", "assistant")
                    addProperty("content", turn.text)
                })
                val toolResultsText = buildString {
                    appendLine("[Tool Results]")
                    for (call in effectiveCalls) {
                        val resultJson = invokeToolWithProgress(context, call, executedTools, onToolProgress)
                        appendLine("Tool `${call.name}` result: $resultJson")
                    }
                    appendLine("Now provide a clear response to the user (or another tool_call block if more steps are needed).")
                }
                messages.add(JsonObject().apply {
                    addProperty("role", "user")
                    addProperty("content", toolResultsText)
                })
            }
        }
        return lastText.ifEmpty {
            "Completed ${executedTools.size} tool action(s): ${executedTools.joinToString { it.name }}."
        }
    }

    private fun parseOpenAiResponse(body: String): LlmTurnResponse {
        val root = JsonParser.parseString(body).asJsonObject
        val choices = root.getAsJsonArray("choices")
        if (choices == null || choices.size() == 0) {
            throw IllegalStateException("Empty choices in response.")
        }
        val msg = choices[0].asJsonObject.getAsJsonObject("message")
            ?: throw IllegalStateException("Missing message in response choice.")
        val contentElem = msg.get("content")
        val text = when {
            contentElem == null || contentElem.isJsonNull -> ""
            contentElem.isJsonPrimitive -> contentElem.asString
            contentElem.isJsonArray -> contentElem.asJsonArray.mapNotNull { part ->
                if (part.isJsonObject) part.asJsonObject.get("text")?.takeIf { it.isJsonPrimitive }?.asString else null
            }.joinToString("\n")
            else -> ""
        }

        val calls = mutableListOf<ParsedToolCall>()
        val tcArr = msg.get("tool_calls")?.takeIf { it.isJsonArray }?.asJsonArray
        tcArr?.forEachIndexed { idx, tcElem ->
            if (!tcElem.isJsonObject) return@forEachIndexed
            val tc = tcElem.asJsonObject
            val id = tc.get("id")?.takeIf { it.isJsonPrimitive }?.asString ?: "call_$idx"
            val fn = tc.get("function")?.takeIf { it.isJsonObject }?.asJsonObject ?: return@forEachIndexed
            val name = fn.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: return@forEachIndexed
            val rawArgs = fn.get("arguments")
            val argsObj = parseArgsObject(rawArgs)
            calls.add(ParsedToolCall(id = id, name = name, arguments = argsObj))
        }

        if (calls.isEmpty() && msg.get("function_call")?.isJsonObject == true) {
            val fc = msg.getAsJsonObject("function_call")
            val name = fc.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
            if (name.isNotEmpty()) {
                calls.add(
                    ParsedToolCall(
                        id = "call_legacy_0",
                        name = name,
                        arguments = parseArgsObject(fc.get("arguments"))
                    )
                )
            }
        }

        return LlmTurnResponse(text = text, toolCalls = calls, rawAssistantBlock = msg)
    }

    // =========================================================================
    // Anthropic Messages Loop (/v1/messages)
    // =========================================================================
    private suspend fun runAnthropicLoop(
        context: Context,
        settings: AiSettings,
        baseSystemPrompt: String,
        historyBefore: List<AiChatMessage>,
        userText: String,
        executedTools: MutableList<AiToolCallRecord>,
        onToolProgress: ((String) -> Unit)?
    ): String {
        val url = normalizeChatUrl(settings.endpointUrl, "anthropic", settings.model)
        var usePromptTools = false

        fun buildBaseMessages(): JsonArray = JsonArray().apply {
            for (m in historyBefore) {
                if (m.role in setOf("user", "assistant") && m.content.isNotBlank()) {
                    add(JsonObject().apply {
                        addProperty("role", m.role)
                        addProperty("content", m.content)
                    })
                }
            }
            add(JsonObject().apply {
                addProperty("role", "user")
                addProperty("content", userText)
            })
        }

        var messages = buildBaseMessages()
        var lastText = ""

        for (iter in 0 until MAX_TOOL_ITERATIONS) {
            val sysText = if (usePromptTools) baseSystemPrompt + "\n" + buildPromptFallbackInstructions() else baseSystemPrompt
            val payload = JsonObject().apply {
                addProperty("model", settings.model.trim())
                addProperty("system", sysText)
                addProperty("max_tokens", settings.maxTokens.coerceAtLeast(256))
                addProperty("temperature", settings.temperature)
                add("messages", messages)
                if (!usePromptTools) {
                    add("tools", buildAnthropicToolsSchema())
                }
            }

            val resp = executeHttp(url, "POST", settings, gson.toJson(payload))
            if (resp.code !in 200..299) {
                if (!usePromptTools && resp.code in setOf(400, 422, 500, 501)) {
                    usePromptTools = true
                    messages = buildBaseMessages()
                    AppRepository.addLog("AI", "Anthropic endpoint rejected native tools (HTTP ${resp.code}); retrying with prompt fallback.")
                    continue
                }
                throw HttpStatusException(resp.code, resp.body, extractHttpErrorMessage(resp.code, resp.body))
            }

            val turn = parseAnthropicResponse(resp.body)
            val effectiveCalls = turn.toolCalls.ifEmpty { parsePromptFallbackToolCalls(turn.text) }
            lastText = stripPromptToolBlocks(turn.text)

            if (effectiveCalls.isEmpty()) {
                return lastText
            }

            if (turn.toolCalls.isNotEmpty() && !usePromptTools && turn.rawAssistantBlock != null) {
                messages.add(JsonObject().apply {
                    addProperty("role", "assistant")
                    add("content", turn.rawAssistantBlock)
                })
                val toolResultsContent = JsonArray()
                for (call in effectiveCalls) {
                    val resultJson = invokeToolWithProgress(context, call, executedTools, onToolProgress)
                    toolResultsContent.add(JsonObject().apply {
                        addProperty("type", "tool_result")
                        addProperty("tool_use_id", call.id)
                        addProperty("content", resultJson)
                    })
                }
                messages.add(JsonObject().apply {
                    addProperty("role", "user")
                    add("content", toolResultsContent)
                })
            } else {
                messages.add(JsonObject().apply {
                    addProperty("role", "assistant")
                    addProperty("content", turn.text)
                })
                val toolResultsText = buildString {
                    appendLine("[Tool Results]")
                    for (call in effectiveCalls) {
                        val resultJson = invokeToolWithProgress(context, call, executedTools, onToolProgress)
                        appendLine("Tool `${call.name}` result: $resultJson")
                    }
                    appendLine("Now provide a clear response to the user.")
                }
                messages.add(JsonObject().apply {
                    addProperty("role", "user")
                    addProperty("content", toolResultsText)
                })
            }
        }
        return lastText.ifEmpty {
            "Completed ${executedTools.size} tool action(s): ${executedTools.joinToString { it.name }}."
        }
    }

    private fun parseAnthropicResponse(body: String): LlmTurnResponse {
        val root = JsonParser.parseString(body).asJsonObject
        val contentArr = root.get("content")?.takeIf { it.isJsonArray }?.asJsonArray
            ?: throw IllegalStateException("Missing content array in Anthropic response.")
        val textParts = mutableListOf<String>()
        val calls = mutableListOf<ParsedToolCall>()
        contentArr.forEachIndexed { idx, blockElem ->
            if (!blockElem.isJsonObject) return@forEachIndexed
            val block = blockElem.asJsonObject
            when (block.get("type")?.takeIf { it.isJsonPrimitive }?.asString) {
                "text" -> block.get("text")?.takeIf { it.isJsonPrimitive }?.asString?.let { textParts.add(it) }
                "tool_use" -> {
                    val id = block.get("id")?.takeIf { it.isJsonPrimitive }?.asString ?: "toolu_$idx"
                    val name = block.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    if (name.isNotEmpty()) {
                        calls.add(
                            ParsedToolCall(
                                id = id,
                                name = name,
                                arguments = parseArgsObject(block.get("input"))
                            )
                        )
                    }
                }
            }
        }
        return LlmTurnResponse(
            text = textParts.joinToString("\n"),
            toolCalls = calls,
            rawAssistantBlock = contentArr
        )
    }

    // =========================================================================
    // Google Gemini GenerateContent Loop (/v1beta/models/{model}:generateContent)
    // =========================================================================
    private suspend fun runGeminiLoop(
        context: Context,
        settings: AiSettings,
        baseSystemPrompt: String,
        historyBefore: List<AiChatMessage>,
        userText: String,
        executedTools: MutableList<AiToolCallRecord>,
        onToolProgress: ((String) -> Unit)?
    ): String {
        val url = normalizeChatUrl(settings.endpointUrl, "gemini", settings.model)
        var usePromptTools = false

        fun buildBaseContents(): JsonArray = JsonArray().apply {
            for (m in historyBefore) {
                if (m.role in setOf("user", "assistant") && m.content.isNotBlank()) {
                    add(JsonObject().apply {
                        addProperty("role", if (m.role == "assistant") "model" else "user")
                        add("parts", JsonArray().apply {
                            add(JsonObject().apply { addProperty("text", m.content) })
                        })
                    })
                }
            }
            add(JsonObject().apply {
                addProperty("role", "user")
                add("parts", JsonArray().apply {
                    add(JsonObject().apply { addProperty("text", userText) })
                })
            })
        }

        var contents = buildBaseContents()
        var lastText = ""

        for (iter in 0 until MAX_TOOL_ITERATIONS) {
            val sysText = if (usePromptTools) baseSystemPrompt + "\n" + buildPromptFallbackInstructions() else baseSystemPrompt
            val payload = JsonObject().apply {
                add("systemInstruction", JsonObject().apply {
                    add("parts", JsonArray().apply {
                        add(JsonObject().apply { addProperty("text", sysText) })
                    })
                })
                add("contents", contents)
                add("generationConfig", JsonObject().apply {
                    addProperty("temperature", settings.temperature)
                    addProperty("maxOutputTokens", settings.maxTokens)
                })
                if (!usePromptTools) {
                    add("tools", buildGeminiToolsSchema())
                }
            }

            val resp = executeHttp(url, "POST", settings, gson.toJson(payload))
            if (resp.code !in 200..299) {
                if (!usePromptTools && resp.code in setOf(400, 422, 500, 501)) {
                    usePromptTools = true
                    contents = buildBaseContents()
                    AppRepository.addLog("AI", "Gemini endpoint rejected native tools (HTTP ${resp.code}); retrying with prompt fallback.")
                    continue
                }
                throw HttpStatusException(resp.code, resp.body, extractHttpErrorMessage(resp.code, resp.body))
            }

            val turn = parseGeminiResponse(resp.body)
            val effectiveCalls = turn.toolCalls.ifEmpty { parsePromptFallbackToolCalls(turn.text) }
            lastText = stripPromptToolBlocks(turn.text)

            if (effectiveCalls.isEmpty()) {
                return lastText
            }

            if (turn.toolCalls.isNotEmpty() && !usePromptTools && turn.rawAssistantBlock != null) {
                contents.add(turn.rawAssistantBlock)
                val responseParts = JsonArray()
                for (call in effectiveCalls) {
                    val resultJson = invokeToolWithProgress(context, call, executedTools, onToolProgress)
                    val parsedResult = try {
                        JsonParser.parseString(resultJson)
                    } catch (_: Exception) {
                        JsonObject().apply { addProperty("output", resultJson) }
                    }
                    responseParts.add(JsonObject().apply {
                        add("functionResponse", JsonObject().apply {
                            addProperty("name", call.name)
                            add("response", if (parsedResult.isJsonObject) parsedResult.asJsonObject else JsonObject().apply {
                                add("result", parsedResult)
                            })
                        })
                    })
                }
                contents.add(JsonObject().apply {
                    addProperty("role", "user")
                    add("parts", responseParts)
                })
            } else {
                contents.add(JsonObject().apply {
                    addProperty("role", "model")
                    add("parts", JsonArray().apply {
                        add(JsonObject().apply { addProperty("text", turn.text) })
                    })
                })
                val toolResultsText = buildString {
                    appendLine("[Tool Results]")
                    for (call in effectiveCalls) {
                        val resultJson = invokeToolWithProgress(context, call, executedTools, onToolProgress)
                        appendLine("Tool `${call.name}` result: $resultJson")
                    }
                    appendLine("Now provide a clear response to the user.")
                }
                contents.add(JsonObject().apply {
                    addProperty("role", "user")
                    add("parts", JsonArray().apply {
                        add(JsonObject().apply { addProperty("text", toolResultsText) })
                    })
                })
            }
        }
        return lastText.ifEmpty {
            "Completed ${executedTools.size} tool action(s): ${executedTools.joinToString { it.name }}."
        }
    }

    private fun parseGeminiResponse(body: String): LlmTurnResponse {
        val root = JsonParser.parseString(body).asJsonObject
        val candidates = root.get("candidates")?.takeIf { it.isJsonArray }?.asJsonArray
        if (candidates == null || candidates.size() == 0) {
            throw IllegalStateException("No candidates returned by Gemini endpoint.")
        }
        val contentObj = candidates[0].asJsonObject.get("content")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: throw IllegalStateException("Missing content in Gemini candidate.")
        val parts = contentObj.get("parts")?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()

        val textParts = mutableListOf<String>()
        val calls = mutableListOf<ParsedToolCall>()
        parts.forEachIndexed { idx, partElem ->
            if (!partElem.isJsonObject) return@forEachIndexed
            val part = partElem.asJsonObject
            part.get("text")?.takeIf { it.isJsonPrimitive }?.asString?.let { textParts.add(it) }
            val fc = part.get("functionCall")?.takeIf { it.isJsonObject }?.asJsonObject
            if (fc != null) {
                val name = fc.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                if (name.isNotEmpty()) {
                    calls.add(
                        ParsedToolCall(
                            id = "gemini_call_$idx",
                            name = name,
                            arguments = parseArgsObject(fc.get("args"))
                        )
                    )
                }
            }
        }
        return LlmTurnResponse(
            text = textParts.joinToString("\n"),
            toolCalls = calls,
            rawAssistantBlock = contentObj
        )
    }

    private fun parseArgsObject(elem: JsonElement?): JsonObject {
        if (elem == null || elem.isJsonNull) return JsonObject()
        return try {
            when {
                elem.isJsonObject -> elem.asJsonObject
                elem.isJsonPrimitive -> {
                    val raw = elem.asString.trim()
                    if (raw.isEmpty()) JsonObject() else JsonParser.parseString(raw).asJsonObject
                }
                else -> JsonObject()
            }
        } catch (_: Exception) {
            JsonObject()
        }
    }

    // =========================================================================
    // Tool Execution Dispatcher & Schemas
    // =========================================================================
    private suspend fun invokeToolWithProgress(
        context: Context,
        call: ParsedToolCall,
        executedTools: MutableList<AiToolCallRecord>,
        onToolProgress: ((String) -> Unit)?
    ): String {
        withContext(Dispatchers.Main) {
            onToolProgress?.invoke("Running ${call.name}...")
        }
        val (resultObj, ok, summary) = try {
            executeTool(context, call.name, call.arguments)
        } catch (e: Exception) {
            val err = JsonObject().apply {
                addProperty("ok", false)
                addProperty("error", e.message ?: "Tool execution failed")
            }
            Triple(err, false, e.message ?: "Failed")
        }
        executedTools.add(
            AiToolCallRecord(
                name = call.name,
                argumentsJson = gson.toJson(call.arguments),
                ok = ok,
                summary = summary
            )
        )
        withContext(Dispatchers.Main) {
            onToolProgress?.invoke("Thinking...")
        }
        return gson.toJson(resultObj)
    }

    private data class ToolDeclaration(
        val name: String,
        val description: String,
        val parameters: JsonObject
    )

    private fun objSchema(
        props: Map<String, Pair<String, String>>,
        required: List<String> = emptyList()
    ): JsonObject = JsonObject().apply {
        addProperty("type", "object")
        add("properties", JsonObject().apply {
            for ((k, v) in props) {
                add(k, JsonObject().apply {
                    addProperty("type", v.first)
                    addProperty("description", v.second)
                })
            }
        })
        if (required.isNotEmpty()) {
            add("required", JsonArray().apply { required.forEach { add(it) } })
        }
    }

    private val toolDeclarations: List<ToolDeclaration> by lazy {
        listOf(
            // READ TOOLS
            ToolDeclaration(
                name = "get_app_snapshot",
                description = "Read complete ModBox VPN Android status: VPN phase, active profile, uptime, live speeds, totals, sing-box version, engine settings, modules, split tunnel counts, and cached .srs rule-sets.",
                parameters = objSchema(emptyMap())
            ),
            ToolDeclaration(
                name = "list_profiles",
                description = "List all saved server profiles (id, name, protocol, server, port, latencyMs, subscriptionId) and subscriptions.",
                parameters = objSchema(emptyMap())
            ),
            ToolDeclaration(
                name = "get_profile_details",
                description = "Get full details of a saved server profile including its sing-box outboundJson (and SSH _proxy configuration) and rawUri.",
                parameters = objSchema(
                    props = mapOf("profile_id" to ("string" to "Server profile ID or exact profile name")),
                    required = listOf("profile_id")
                )
            ),
            ToolDeclaration(
                name = "get_split_tunnel",
                description = "Get current Split Tunnel mode (global, bypass, proxy_only), all website/domain/IP/geosite rules (with resolved target profile names), and selected Android app packages.",
                parameters = objSchema(emptyMap())
            ),
            ToolDeclaration(
                name = "get_settings",
                description = "Get EngineSettings, FeatureModules, UpdaterSettings, and UpdateCheckSummary.",
                parameters = objSchema(emptyMap())
            ),
            ToolDeclaration(
                name = "get_logs",
                description = "Read recent live logs from ModBox VPN (CORE, VPN, TUN, LIMITER, UPDATER, AI, ERROR).",
                parameters = objSchema(
                    props = mapOf(
                        "limit" to ("integer" to "Max log lines to return (default 50, max 200)"),
                        "source" to ("string" to "Optional source filter e.g. ERROR, CORE, VPN, TUN"),
                        "search" to ("string" to "Optional substring search filter")
                    )
                )
            ),
            ToolDeclaration(
                name = "get_generated_config",
                description = "Get the redacted live sing-box JSON configuration (or generate a redacted preview for the selected profile).",
                parameters = objSchema(emptyMap())
            ),
            ToolDeclaration(
                name = "list_installed_apps",
                description = "Search installed Android apps via PackageManager to find exact package names for per-app split tunneling.",
                parameters = objSchema(
                    props = mapOf(
                        "query" to ("string" to "Optional search query matching app label or package name"),
                        "include_system" to ("boolean" to "Include Android system apps (default false)")
                    )
                )
            ),
            ToolDeclaration(
                name = "ping_profiles",
                description = "Run TCP connect latency test on one profile or all saved server profiles and save latencyMs.",
                parameters = objSchema(
                    props = mapOf("profile_id" to ("string" to "Optional profile ID to ping; omit to ping all profiles"))
                )
            ),
            ToolDeclaration(
                name = "check_chain_health",
                description = "Probe the active VPN tunnel through the local proxy to check live exit IP, Cloudflare PoP/colo, country, WARP status, Google/YouTube GeoIP region (GL), Gemini status (clean/captcha/geo_blocked), ChatGPT status (clean/challenge), latency in ms, and overall cleanliness.",
                parameters = objSchema(emptyMap())
            ),
            // WRITE / CONTROL TOOLS
            ToolDeclaration(
                name = "vpn_control",
                description = "Control the VPN connection: connect, disconnect, reconnect, or select_profile.",
                parameters = objSchema(
                    props = mapOf(
                        "action" to ("string" to "One of: connect, disconnect, reconnect, select_profile"),
                        "profile_id" to ("string" to "Optional profile ID or name to select before connecting/reconnecting")
                    ),
                    required = listOf("action")
                )
            ),
            ToolDeclaration(
                name = "update_engine_settings",
                description = "Update any EngineSettings field: blockQuicUdp443, blockIpv6, bypassLan, allowInsecureTls, dnsStrategy (ipv4_only|prefer_ipv4|auto), remoteDns, directDns, tunMtu, mixedPort, lanProxyEnabled, lanProxyPort, logLevel, theme (obsidian-gold|emerald-velvet|midnight-sapphire|crimson-ruby), utlsFingerprintOverride (\"\"|edge|firefox|safari|ios|chrome|randomized|random), globalSpeedCapEnabled, globalDownRate, globalUpRate, globalSpeedUnit (Mbps|MB/s), warpChainEnabled, warpProfileId, warpCleanMode (google_ai|google_all|off), or resetDefaults=true.",
                parameters = objSchema(
                    props = mapOf(
                        "patch" to ("object" to "JSON object of EngineSettings fields to update")
                    )
                )
            ),
            ToolDeclaration(
                name = "generate_cloudflare_warp",
                description = "Register and save a free low-latency Cloudflare WARP WireGuard profile (1280 MTU, 4 workers, 25s keepalive, clean EU endpoint by default), optionally chained through the active server ('__active__'), a specific server profile, or direct (''), and optionally enable global all-traffic WARP chaining.",
                parameters = objSchema(
                    props = mapOf(
                        "name" to ("string" to "Optional display name (defaults to 'Cloudflare WARP (Chained)' or 'Cloudflare WARP')"),
                        "detour_profile_id" to ("string" to "Optional chain detour: '__active__' (default, chains via active server), '' or 'direct' for no chain, or a saved profile ID/name"),
                        "port" to ("integer" to "Optional Cloudflare WARP UDP port: 2408 (default), 500, 1701, or 4500"),
                        "endpoint_ip" to ("string" to "Optional clean Cloudflare WARP IPv4 endpoint (defaults to '188.114.97.3' Clean EU; alternatives: '188.114.99.3', '188.114.96.3', '188.114.98.3', '162.159.192.1')"),
                        "enable_all_traffic" to ("boolean" to "If true, immediately enable global all-traffic WARP chaining (warpChainEnabled=true) with the generated profile")
                    )
                )
            ),
            ToolDeclaration(
                name = "set_warp_chain",
                description = "Enable or disable global all-traffic Cloudflare WARP chaining (warpChainEnabled), optionally select which saved WARP profile to exit through (warpProfileId), and optionally set Clean-Exit Guard mode (warpCleanMode: google_ai, google_all, or off).",
                parameters = objSchema(
                    props = mapOf(
                        "enabled" to ("boolean" to "true to chain all traffic through WARP, false for 1-Hop mode"),
                        "warp_profile_id" to ("string" to "Optional saved WARP profile ID or name to use as the WARP exit"),
                        "warp_clean_mode" to ("string" to "Optional Clean-Exit Guard mode: 'google_ai' (recommended, routes Gemini/AI Studio via primary server), 'google_all' (routes all Google/YouTube via primary server), or 'off' (everything through WARP)")
                    ),
                    required = listOf("enabled")
                )
            ),
            ToolDeclaration(
                name = "switch_warp_endpoint",
                description = "Switch a saved Cloudflare WARP profile's WireGuard endpoint IP to a clean EU/FRA Anycast endpoint (e.g. 188.114.97.3, 188.114.99.3, 188.114.96.3, 188.114.98.3), automatically moving away from 162.159.192.* or cycling clean endpoints when endpoint_ip is omitted.",
                parameters = objSchema(
                    props = mapOf(
                        "profile_id" to ("string" to "Optional saved WARP profile ID or name; omit to update the active/resolved WARP profile"),
                        "endpoint_ip" to ("string" to "Optional explicit IPv4 endpoint (e.g. '188.114.97.3'); omit to auto-switch to the next clean EU endpoint")
                    )
                )
            ),
            ToolDeclaration(
                name = "toggle_module",
                description = "Enable or disable a ModBox feature module: splitTunnel, trafficGraph, liveLogs, autoUpdater, aiAssistant.",
                parameters = objSchema(
                    props = mapOf(
                        "module" to ("string" to "One of: splitTunnel, trafficGraph, liveLogs, autoUpdater, aiAssistant"),
                        "enabled" to ("boolean" to "true to enable, false to disable")
                    ),
                    required = listOf("module", "enabled")
                )
            ),
            ToolDeclaration(
                name = "import_profiles",
                description = "Import one or more server profiles from share URIs (vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg://, ssh://), Base64 subscriptions, or sing-box JSON.",
                parameters = objSchema(
                    props = mapOf("raw_text" to ("string" to "Share URI(s), Base64 text, or sing-box JSON")),
                    required = listOf("raw_text")
                )
            ),
            ToolDeclaration(
                name = "upsert_profile",
                description = "Create a new server profile or update an existing profile (including editing outbound_json, SSH _proxy host/port/payload/SNI, or multi-hop proxy chaining via detour_profile_id).",
                parameters = objSchema(
                    props = mapOf(
                        "id" to ("string" to "Optional existing profile ID to update; omit to create new"),
                        "name" to ("string" to "Display name for the profile"),
                        "protocol" to ("string" to "Protocol type e.g. vless, vmess, trojan, shadowsocks, hysteria2, tuic, wireguard, ssh"),
                        "server" to ("string" to "Server hostname or IP"),
                        "port" to ("integer" to "Server port (1-65535)"),
                        "outbound_json" to ("string" to "Valid sing-box outbound JSON string (or JSON object)"),
                        "raw_uri" to ("string" to "Optional share URI"),
                        "detour_profile_id" to ("string" to "Optional proxy chaining detour: ''/'direct' to clear, '__active__' for active primary server, or another saved profile ID/name")
                    ),
                    required = listOf("name", "protocol", "server", "port", "outbound_json")
                )
            ),
            ToolDeclaration(
                name = "delete_profile",
                description = "Delete a saved server profile by ID or name.",
                parameters = objSchema(
                    props = mapOf("profile_id" to ("string" to "Profile ID or exact name to delete")),
                    required = listOf("profile_id")
                )
            ),
            ToolDeclaration(
                name = "set_split_tunnel_mode",
                description = "Set Split Tunnel mode: global, bypass, or proxy_only.",
                parameters = objSchema(
                    props = mapOf("mode" to ("string" to "One of: global, bypass, proxy_only")),
                    required = listOf("mode")
                )
            ),
            ToolDeclaration(
                name = "manage_split_website_rule",
                description = "Add, update, toggle, or delete a Split Tunnel website/domain/IP/geosite rule. Supports action='direct'|'proxy'|'block'|'mode'|'profile' with target_profile_id to route specific domains/IPs/geosites through another saved server config.",
                parameters = objSchema(
                    props = mapOf(
                        "operation" to ("string" to "One of: add, update, toggle, delete"),
                        "id" to ("string" to "Rule ID (for update, toggle, delete; or match by value)"),
                        "value" to ("string" to "Domain, IP/CIDR, geosite:name, or geoip:code"),
                        "match_type" to ("string" to "Optional: auto, domain_suffix, domain, domain_keyword, ip_cidr, rule_set"),
                        "action" to ("string" to "One of: direct, proxy, block, mode, profile"),
                        "target_profile_id" to ("string" to "Target server profile ID (or exact profile name) when action='profile'"),
                        "enabled" to ("boolean" to "Optional enabled state")
                    ),
                    required = listOf("operation")
                )
            ),
            ToolDeclaration(
                name = "manage_split_app_packages",
                description = "Add, remove, or replace Android app package names in Split Tunnel per-app list.",
                parameters = objSchema(
                    props = mapOf(
                        "operation" to ("string" to "One of: add, remove, replace, clear"),
                        "package_names" to ("string" to "Comma-separated or JSON array of Android package names e.g. com.google.android.youtube")
                    ),
                    required = listOf("operation")
                )
            ),
            ToolDeclaration(
                name = "manage_updater",
                description = "Check upstream releases, refresh cached .srs rule-sets, or update auto-updater preferences.",
                parameters = objSchema(
                    props = mapOf(
                        "action" to ("string" to "One of: check_updates, refresh_rulesets, update_settings"),
                        "patch" to ("object" to "Optional settings patch for update_settings (autoCheck, autoUpdateRulesets, includePrerelease, appRepo)")
                    ),
                    required = listOf("action")
                )
            ),
            ToolDeclaration(
                name = "clear_logs",
                description = "Clear the in-memory live logs buffer.",
                parameters = objSchema(emptyMap())
            )
        )
    }

    private fun buildOpenAiToolsSchema(): JsonArray = JsonArray().apply {
        for (t in toolDeclarations) {
            add(JsonObject().apply {
                addProperty("type", "function")
                add("function", JsonObject().apply {
                    addProperty("name", t.name)
                    addProperty("description", t.description)
                    add("parameters", t.parameters)
                })
            })
        }
    }

    private fun buildAnthropicToolsSchema(): JsonArray = JsonArray().apply {
        for (t in toolDeclarations) {
            add(JsonObject().apply {
                addProperty("name", t.name)
                addProperty("description", t.description)
                add("input_schema", t.parameters)
            })
        }
    }

    private fun buildGeminiToolsSchema(): JsonArray = JsonArray().apply {
        add(JsonObject().apply {
            add("functionDeclarations", JsonArray().apply {
                for (t in toolDeclarations) {
                    add(JsonObject().apply {
                        addProperty("name", t.name)
                        addProperty("description", t.description)
                        val rawProps = t.parameters.getAsJsonObject("properties")
                        if (rawProps != null && rawProps.size() > 0) {
                            val geminiProps = JsonObject()
                            for ((k, v) in rawProps.entrySet()) {
                                val pObj = v.asJsonObject.deepCopy()
                                if (pObj.get("type")?.asString == "object" && !pObj.has("properties")) {
                                    pObj.addProperty("type", "string")
                                    val desc = pObj.get("description")?.asString.orEmpty()
                                    pObj.addProperty("description", "$desc (provide as a JSON object string)")
                                }
                                geminiProps.add(k, pObj)
                            }
                            val geminiParams = JsonObject().apply {
                                addProperty("type", "object")
                                add("properties", geminiProps)
                                t.parameters.get("required")?.let { add("required", it.deepCopy()) }
                            }
                            add("parameters", geminiParams)
                        }
                    })
                }
            })
        })
    }

    // =========================================================================
    // Tool Implementations (Full Visibility & Full Control)
    // =========================================================================
    private suspend fun executeTool(
        context: Context,
        name: String,
        args: JsonObject
    ): Triple<JsonObject, Boolean, String> {
        return when (name) {
            "get_app_snapshot" -> toolGetAppSnapshot()
            "list_profiles" -> toolListProfiles()
            "get_profile_details" -> toolGetProfileDetails(args)
            "get_split_tunnel" -> toolGetSplitTunnel()
            "get_settings" -> toolGetSettings()
            "get_logs" -> toolGetLogs(args)
            "get_generated_config" -> toolGetGeneratedConfig()
            "list_installed_apps" -> toolListInstalledApps(context, args)
            "ping_profiles" -> toolPingProfiles(args)
            "check_chain_health" -> toolCheckChainHealth()
            "vpn_control" -> toolVpnControl(context, args)
            "update_engine_settings" -> toolUpdateEngineSettings(args)
            "generate_cloudflare_warp" -> toolGenerateCloudflareWarp(args)
            "set_warp_chain" -> toolSetWarpChain(args)
            "switch_warp_endpoint" -> toolSwitchWarpEndpoint(args)
            "toggle_module" -> toolToggleModule(args)
            "import_profiles" -> toolImportProfiles(args)
            "upsert_profile" -> toolUpsertProfile(args)
            "delete_profile" -> toolDeleteProfile(args)
            "set_split_tunnel_mode" -> toolSetSplitTunnelMode(args)
            "manage_split_website_rule" -> toolManageSplitWebsiteRule(args)
            "manage_split_app_packages" -> toolManageSplitAppPackages(context, args)
            "manage_updater" -> toolManageUpdater(args)
            "clear_logs" -> toolClearLogs()
            else -> {
                val err = JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Unknown tool: $name")
                }
                Triple(err, false, "Unknown tool $name")
            }
        }
    }

    private fun findProfileByIdOrName(query: String?): ServerProfile? {
        val q = (query ?: "").trim()
        if (q.isEmpty()) return null
        val profiles = AppRepository.profilesStore.value.profiles
        return profiles.firstOrNull { it.id == q }
            ?: profiles.firstOrNull { it.name.equals(q, ignoreCase = true) }
            ?: profiles.firstOrNull { it.name.lowercase().contains(q.lowercase()) }
    }

    private fun JsonObject.str(vararg keys: String): String? {
        for (k in keys) {
            val e = this.get(k) ?: continue
            if (e.isJsonPrimitive) return e.asString
        }
        return null
    }

    private fun JsonObject.int(vararg keys: String): Int? {
        for (k in keys) {
            val e = this.get(k) ?: continue
            if (e.isJsonPrimitive) {
                runCatching { return e.asInt }.onFailure {
                    e.asString.trim().toIntOrNull()?.let { return it }
                }
            }
        }
        return null
    }

    private fun JsonObject.double(vararg keys: String): Double? {
        for (k in keys) {
            val e = this.get(k) ?: continue
            if (e.isJsonPrimitive) {
                runCatching { return e.asDouble }.onFailure {
                    e.asString.trim().toDoubleOrNull()?.let { return it }
                }
            }
        }
        return null
    }

    private fun JsonObject.bool(vararg keys: String): Boolean? {
        for (k in keys) {
            val e = this.get(k) ?: continue
            if (e.isJsonPrimitive) {
                val p = e.asJsonPrimitive
                if (p.isBoolean) return p.asBoolean
                when (p.asString.trim().lowercase()) {
                    "true", "1", "yes", "on" -> return true
                    "false", "0", "no", "off" -> return false
                }
            }
        }
        return null
    }

    private fun toolGetAppSnapshot(): Triple<JsonObject, Boolean, String> {
        val vpn = AppRepository.vpnState.value
        val store = AppRepository.profilesStore.value
        val selected = AppRepository.getSelectedProfile()
        val eng = AppRepository.engineSettings.value
        val mod = AppRepository.modules.value
        val split = AppRepository.splitTunnel.value
        val ruleSets = AppRepository.listCachedRuleSets()
        val uptimeSec = if (vpn.phase == ConnectionPhase.CONNECTED && vpn.connectedSince > 0L) {
            ((System.currentTimeMillis() - vpn.connectedSince) / 1000L).coerceAtLeast(0L)
        } else 0L

        val warpProfiles = AppRepository.findWarpProfiles(store.profiles)
        val resolvedWarp = AppRepository.resolveWarpProfile(eng, store.profiles)

        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("appVersion", BuildConfig.VERSION_NAME)
            addProperty("warpChainEnabled", eng.warpChainEnabled)
            addProperty("warpProfileId", eng.warpProfileId)
            addProperty("warpCleanMode", eng.warpCleanMode)
            add("vpn", JsonObject().apply {
                addProperty("phase", vpn.phase.name)
                addProperty("activeProfileId", vpn.activeProfileId)
                addProperty("activeProfileName", vpn.activeProfileName)
                addProperty("uptimeSeconds", uptimeSec)
                addProperty("upSpeedBps", vpn.upSpeedBps)
                addProperty("downSpeedBps", vpn.downSpeedBps)
                addProperty("totalUpBytes", vpn.totalUpBytes)
                addProperty("totalDownBytes", vpn.totalDownBytes)
                addProperty("errorMessage", vpn.errorMessage)
                addProperty("coreVersion", vpn.coreVersion)
                addProperty("globalSpeedCapLive", ModBoxVpnService.isGlobalCapLive())
            })
            add("profiles", JsonObject().apply {
                addProperty("count", store.profiles.size)
                addProperty("warpCount", warpProfiles.size)
                addProperty("subscriptionsCount", store.subscriptions.size)
                addProperty("selectedId", selected?.id)
                addProperty("selectedName", selected?.name)
                addProperty("selectedProtocol", selected?.protocol)
            })
            add("warpChain", JsonObject().apply {
                addProperty("warpChainEnabled", eng.warpChainEnabled)
                addProperty("warpProfileId", eng.warpProfileId)
                addProperty("warpCleanMode", eng.warpCleanMode)
                addProperty("resolvedWarpProfileId", resolvedWarp?.id ?: "")
                addProperty("resolvedWarpProfileName", resolvedWarp?.name ?: "")
                addProperty("resolvedWarpEndpoint", resolvedWarp?.server ?: "")
                addProperty("warpProfilesCount", warpProfiles.size)
            })
            add("engineSettings", gson.toJsonTree(eng))
            add("modules", gson.toJsonTree(mod))
            add("splitTunnel", JsonObject().apply {
                addProperty("mode", split.mode)
                addProperty("websiteRulesCount", split.websites.size)
                addProperty("enabledWebsiteRulesCount", split.websites.count { it.enabled })
                addProperty("profileRoutedRulesCount", split.websites.count { it.action == "profile" })
                addProperty("appPackagesCount", split.appPackages.size)
            })
            add("cachedRuleSets", gson.toJsonTree(ruleSets))
        }
        return Triple(res, true, "VPN ${vpn.phase.name}, ${store.profiles.size} profile(s)")
    }

    private fun toolListProfiles(): Triple<JsonObject, Boolean, String> {
        val store = AppRepository.profilesStore.value
        val arr = JsonArray()
        for (p in store.profiles) {
            val isWarp = AppRepository.isWarpProfile(p)
            val detourId = AppRepository.extractDetourProfileId(p)
            arr.add(JsonObject().apply {
                addProperty("id", p.id)
                addProperty("name", p.name)
                addProperty("protocol", p.protocol)
                addProperty("server", p.server)
                addProperty("port", p.port)
                addProperty("selected", p.id == store.selectedId)
                addProperty("isWarp", isWarp)
                if (detourId.isNotEmpty()) addProperty("detourProfileId", detourId)
                if (p.latencyMs != null) addProperty("latencyMs", p.latencyMs)
                if (p.subscriptionId != null) addProperty("subscriptionId", p.subscriptionId)
            })
        }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("selectedId", store.selectedId)
            addProperty("count", store.profiles.size)
            add("profiles", arr)
            add("subscriptions", gson.toJsonTree(store.subscriptions))
        }
        return Triple(res, true, "Listed ${store.profiles.size} profile(s)")
    }

    private fun toolGetProfileDetails(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val query = args.str("profile_id", "id", "name")
        val profile = findProfileByIdOrName(query)
            ?: return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Profile not found: ${query ?: "(empty)"}")
                },
                false,
                "Profile not found"
            )
        val parsedOutbound = try {
            JsonParser.parseString(profile.outboundJson)
        } catch (_: Exception) {
            null
        }
        val detourId = AppRepository.extractDetourProfileId(profile)
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("id", profile.id)
            addProperty("name", profile.name)
            addProperty("protocol", profile.protocol)
            addProperty("server", profile.server)
            addProperty("port", profile.port)
            addProperty("isWarp", AppRepository.isWarpProfile(profile))
            addProperty("detourProfileId", detourId)
            addProperty("rawUri", profile.rawUri)
            addProperty("subscriptionId", profile.subscriptionId)
            addProperty("latencyMs", profile.latencyMs)
            if (parsedOutbound != null) {
                add("outbound", parsedOutbound)
            }
            addProperty("outboundJson", profile.outboundJson)
        }
        return Triple(res, true, "Read profile ${profile.name} (${profile.protocol})")
    }

    private fun toolGetSplitTunnel(): Triple<JsonObject, Boolean, String> {
        val split = AppRepository.splitTunnel.value
        val profilesById = AppRepository.profilesStore.value.profiles.associateBy { it.id }
        val rulesArr = JsonArray()
        for (w in split.websites) {
            val targetProfile = w.targetProfileId?.let { profilesById[it] }
            rulesArr.add(JsonObject().apply {
                addProperty("id", w.id)
                addProperty("value", w.value)
                addProperty("matchType", w.matchType)
                addProperty("action", w.action)
                addProperty("enabled", w.enabled)
                if (w.targetProfileId != null) {
                    addProperty("targetProfileId", w.targetProfileId)
                    addProperty("targetProfileName", targetProfile?.name ?: "")
                    addProperty("targetProfileMissing", targetProfile == null)
                }
            })
        }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("mode", split.mode)
            add("websites", rulesArr)
            add("appPackages", gson.toJsonTree(split.appPackages))
        }
        return Triple(res, true, "Split mode=${split.mode}, ${split.websites.size} website rule(s), ${split.appPackages.size} app(s)")
    }

    private fun toolGetSettings(): Triple<JsonObject, Boolean, String> {
        val eng = AppRepository.engineSettings.value
        val ai = AppRepository.aiSettings.value
        val resolvedWarp = AppRepository.resolveWarpProfile(eng)
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("warpChainEnabled", eng.warpChainEnabled)
            addProperty("warpProfileId", eng.warpProfileId)
            addProperty("warpCleanMode", eng.warpCleanMode)
            addProperty("resolvedWarpProfileName", resolvedWarp?.name ?: "")
            add("engineSettings", gson.toJsonTree(eng))
            add("modules", gson.toJsonTree(AppRepository.modules.value))
            add("updaterSettings", gson.toJsonTree(AppRepository.updaterSettings.value))
            add("updateSummary", gson.toJsonTree(AppRepository.updateSummary.value))
            add("aiSettings", JsonObject().apply {
                addProperty("endpointUrl", ai.endpointUrl)
                addProperty("apiFormat", ai.apiFormat)
                addProperty("model", ai.model)
                addProperty("routeViaVpn", ai.routeViaVpn)
                addProperty("hasApiKey", ai.apiKey.isNotBlank())
            })
        }
        return Triple(res, true, "Read engine, modules & updater settings")
    }

    private fun toolGetLogs(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val limit = (args.int("limit") ?: 50).coerceIn(1, 200)
        val sourceFilter = args.str("source")?.trim()?.lowercase().orEmpty()
        val searchFilter = args.str("search", "query")?.trim()?.lowercase().orEmpty()
        val allLogs = AppRepository.logs.value
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

        val filtered = allLogs.filter { entry ->
            (sourceFilter.isEmpty() || entry.source.lowercase() == sourceFilter) &&
                (searchFilter.isEmpty() || entry.message.lowercase().contains(searchFilter) || entry.source.lowercase().contains(searchFilter))
        }.takeLast(limit)

        val arr = JsonArray()
        for (e in filtered) {
            arr.add(JsonObject().apply {
                addProperty("time", fmt.format(Date(e.timestamp)))
                addProperty("source", e.source)
                addProperty("message", e.message)
            })
        }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("totalBuffered", allLogs.size)
            addProperty("returnedCount", filtered.size)
            add("logs", arr)
        }
        return Triple(res, true, "Returned ${filtered.size} log line(s)")
    }

    private fun toolGetGeneratedConfig(): Triple<JsonObject, Boolean, String> {
        val liveRedacted = AppRepository.getRedactedLastGeneratedConfigJson()
        if (!liveRedacted.isNullOrBlank()) {
            val res = JsonObject().apply {
                addProperty("ok", true)
                addProperty("source", "live")
                addProperty("configJson", liveRedacted)
            }
            return Triple(res, true, "Read redacted live sing-box config")
        }

        val profile = AppRepository.getSelectedProfile()
            ?: return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "No server profile selected to generate config preview.")
                },
                false,
                "No profile selected"
            )

        val preview = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = AppRepository.engineSettings.value,
            splitTunnel = AppRepository.splitTunnel.value,
            ruleSetsDir = AppRepository.ruleSetsDir,
            cacheDbFile = File(AppRepository.filesDir, "cache.db"),
            clashSecret = "***REDACTED***",
            extraProfiles = AppRepository.profilesStore.value.profiles
        )
        val redacted = AppRepository.redactConfigJson(preview)
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("source", "preview")
            addProperty("profileName", profile.name)
            addProperty("configJson", redacted)
        }
        return Triple(res, true, "Generated redacted sing-box config preview for ${profile.name}")
    }

    private fun toolListInstalledApps(context: Context, args: JsonObject): Triple<JsonObject, Boolean, String> {
        val query = args.str("query", "search")?.trim()?.lowercase().orEmpty()
        val includeSystem = args.bool("include_system", "includeSystem") ?: false
        val limit = (args.int("limit") ?: 60).coerceIn(1, 150)
        val selectedPkgs = AppRepository.splitTunnel.value.appPackages.toSet()

        val pm = context.packageManager
        val matched = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            .asSequence()
            .filter { it.packageName != context.packageName }
            .map { app ->
                val isSys = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val label = pm.getApplicationLabel(app).toString()
                Triple(app.packageName, label, isSys)
            }
            .filter { (pkg, _, isSys) -> includeSystem || !isSys || pkg in selectedPkgs }
            .filter { (pkg, label, _) ->
                query.isEmpty() || label.lowercase().contains(query) || pkg.lowercase().contains(query)
            }
            .sortedWith(compareByDescending<Triple<String, String, Boolean>> { it.first in selectedPkgs }.thenBy { it.second.lowercase() })
            .toList()

        val arr = JsonArray()
        for ((pkg, label, isSys) in matched.take(limit)) {
            arr.add(JsonObject().apply {
                addProperty("packageName", pkg)
                addProperty("label", label)
                addProperty("isSystem", isSys)
                addProperty("inSplitTunnel", pkg in selectedPkgs)
            })
        }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("totalMatched", matched.size)
            addProperty("returnedCount", arr.size())
            add("apps", arr)
        }
        return Triple(res, true, "Found ${matched.size} matching installed app(s)")
    }

    private suspend fun toolPingProfiles(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val targetQuery = args.str("profile_id", "id", "name")
        val allProfiles = AppRepository.profilesStore.value.profiles
        val targets = if (!targetQuery.isNullOrBlank()) {
            val found = findProfileByIdOrName(targetQuery)
                ?: return Triple(
                    JsonObject().apply {
                        addProperty("ok", false)
                        addProperty("error", "Profile not found: $targetQuery")
                    },
                    false,
                    "Profile not found"
                )
            listOf(found)
        } else {
            allProfiles
        }

        if (targets.isEmpty()) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "No server profiles saved.")
                },
                false,
                "No profiles to ping"
            )
        }

        val pingResults = coroutineScope {
            targets.map { p ->
                async(Dispatchers.IO) {
                    val (host, port) = UriParser.pingTarget(p)
                    val ms = UriParser.tcpPing(host, port, 3000)
                    Triple(p, "$host:$port", ms)
                }
            }.awaitAll()
        }

        AppRepository.updateProfileLatencies(pingResults.associate { it.first.id to it.third })

        val arr = JsonArray()
        for ((p, endpoint, ms) in pingResults) {
            arr.add(JsonObject().apply {
                addProperty("id", p.id)
                addProperty("name", p.name)
                addProperty("protocol", p.protocol)
                addProperty("pingTarget", endpoint)
                addProperty("reachable", ms != null)
                if (ms != null) addProperty("latencyMs", ms)
            })
        }
        val reachableCount = pingResults.count { it.third != null }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("pingedCount", pingResults.size)
            addProperty("reachableCount", reachableCount)
            add("results", arr)
        }
        return Triple(res, true, "Pinged ${pingResults.size} profile(s) ($reachableCount reachable)")
    }

    private fun toolVpnControl(context: Context, args: JsonObject): Triple<JsonObject, Boolean, String> {
        val action = (args.str("action") ?: "").trim().lowercase()
        val profileQuery = args.str("profile_id", "id", "name")

        if (!profileQuery.isNullOrBlank()) {
            val target = findProfileByIdOrName(profileQuery)
                ?: return Triple(
                    JsonObject().apply {
                        addProperty("ok", false)
                        addProperty("error", "Profile not found: $profileQuery")
                    },
                    false,
                    "Profile not found"
                )
            AppRepository.selectProfile(target.id)
        }

        val selected = AppRepository.getSelectedProfile()
        return when (action) {
            "select_profile", "select" -> {
                if (selected == null) {
                    Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "No profile available to select.")
                        },
                        false,
                        "No profile selected"
                    )
                } else {
                    Triple(
                        JsonObject().apply {
                            addProperty("ok", true)
                            addProperty("action", "select_profile")
                            addProperty("selectedProfileId", selected.id)
                            addProperty("selectedProfileName", selected.name)
                            addProperty("vpnPhase", AppRepository.vpnState.value.phase.name)
                        },
                        true,
                        "Selected ${selected.name}"
                    )
                }
            }
            "disconnect", "stop" -> {
                ModBoxVpnService.startDisconnect(context)
                Triple(
                    JsonObject().apply {
                        addProperty("ok", true)
                        addProperty("action", "disconnect")
                        addProperty("message", "Disconnect signal sent to ModBoxVpnService.")
                    },
                    true,
                    "Sent disconnect"
                )
            }
            "reconnect", "restart" -> {
                if (selected == null) {
                    return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "Select or import a server profile before reconnecting.")
                        },
                        false,
                        "No profile selected"
                    )
                }
                val prep = VpnService.prepare(context)
                if (prep != null) {
                    Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("consentRequired", true)
                            addProperty("error", "Android VPN permission consent is required. Tap Connect on the Dashboard once to grant VPN permission.")
                        },
                        false,
                        "VPN consent required"
                    )
                } else {
                    ModBoxVpnService.startReconnect(context)
                    Triple(
                        JsonObject().apply {
                            addProperty("ok", true)
                            addProperty("action", "reconnect")
                            addProperty("profileName", selected.name)
                        },
                        true,
                        "Reconnecting to ${selected.name}"
                    )
                }
            }
            "connect", "start" -> {
                if (selected == null) {
                    return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "No server profile selected. Import a server first.")
                        },
                        false,
                        "No profile selected"
                    )
                }
                val prep = VpnService.prepare(context)
                if (prep != null) {
                    Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("consentRequired", true)
                            addProperty("error", "Android VPN permission consent is required. Ask the user to tap Connect on the Dashboard to approve the Android VPN dialog.")
                        },
                        false,
                        "VPN consent required"
                    )
                } else {
                    ModBoxVpnService.startConnect(context)
                    Triple(
                        JsonObject().apply {
                            addProperty("ok", true)
                            addProperty("action", "connect")
                            addProperty("profileName", selected.name)
                        },
                        true,
                        "Connecting to ${selected.name}"
                    )
                }
            }
            else -> Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Unsupported vpn_control action '$action'. Use connect, disconnect, reconnect, or select_profile.")
                },
                false,
                "Invalid vpn_control action"
            )
        }
    }

    private fun toolUpdateEngineSettings(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val patch = args.get("patch")?.let { parseArgsObject(it) }?.takeIf { it.size() > 0 } ?: args
        if (patch.bool("resetDefaults", "reset_defaults") == true) {
            AppRepository.resetEngineDefaults()
            val cur = AppRepository.engineSettings.value
            return Triple(
                JsonObject().apply {
                    addProperty("ok", true)
                    addProperty("resetDefaults", true)
                    add("engineSettings", gson.toJsonTree(cur))
                },
                true,
                "Reset EngineSettings to ModBox defaults"
            )
        }

        val changed = mutableListOf<String>()
        AppRepository.updateEngineSettings { cur ->
            var next = cur
            patch.bool("blockQuicUdp443", "block_quic_udp443", "block_quic_udp_443")?.let {
                next = next.copy(blockQuicUdp443 = it); changed.add("blockQuicUdp443=$it")
            }
            patch.bool("blockIpv6", "block_ipv6")?.let {
                next = next.copy(blockIpv6 = it); changed.add("blockIpv6=$it")
            }
            patch.bool("bypassLan", "bypass_lan")?.let {
                next = next.copy(bypassLan = it); changed.add("bypassLan=$it")
            }
            patch.bool("allowInsecureTls", "allow_insecure_tls")?.let {
                next = next.copy(allowInsecureTls = it); changed.add("allowInsecureTls=$it")
            }
            patch.str("dnsStrategy", "dns_strategy")?.trim()?.lowercase()?.takeIf {
                it in setOf("ipv4_only", "prefer_ipv4", "auto")
            }?.let {
                next = next.copy(dnsStrategy = it); changed.add("dnsStrategy=$it")
            }
            patch.str("remoteDns", "remote_dns")?.trim()?.takeIf { it.isNotEmpty() }?.let {
                next = next.copy(remoteDns = it); changed.add("remoteDns=$it")
            }
            patch.str("directDns", "direct_dns")?.trim()?.takeIf { it.isNotEmpty() }?.let {
                next = next.copy(directDns = it); changed.add("directDns=$it")
            }
            patch.int("tunMtu", "tun_mtu")?.let {
                val mtu = it.coerceIn(1280, 9000)
                next = next.copy(tunMtu = mtu); changed.add("tunMtu=$mtu")
            }
            patch.int("mixedPort", "mixed_port")?.takeIf { it in 1024..65535 }?.let {
                next = next.copy(mixedPort = it); changed.add("mixedPort=$it")
            }
            patch.int("clashApiPort", "clash_api_port")?.takeIf { it in 1024..65535 }?.let {
                next = next.copy(clashApiPort = it); changed.add("clashApiPort=$it")
            }
            patch.bool("lanProxyEnabled", "lan_proxy_enabled")?.let {
                next = next.copy(lanProxyEnabled = it); changed.add("lanProxyEnabled=$it")
            }
            patch.int("lanProxyPort", "lan_proxy_port")?.takeIf { it in 1024..65535 }?.let {
                next = next.copy(lanProxyPort = it); changed.add("lanProxyPort=$it")
            }
            patch.str("logLevel", "log_level")?.trim()?.lowercase()?.takeIf {
                it in setOf("trace", "debug", "info", "warn", "error", "fatal", "panic")
            }?.let {
                next = next.copy(logLevel = it); changed.add("logLevel=$it")
            }
            patch.str("theme")?.trim()?.lowercase()?.takeIf {
                it in setOf("obsidian-gold", "emerald-velvet", "midnight-sapphire", "crimson-ruby")
            }?.let {
                next = next.copy(theme = it); changed.add("theme=$it")
            }
            if (patch.has("utlsFingerprintOverride") || patch.has("utls_fingerprint_override")) {
                val fp = (patch.str("utlsFingerprintOverride", "utls_fingerprint_override") ?: "").trim().lowercase()
                next = next.copy(utlsFingerprintOverride = fp); changed.add("utlsFingerprintOverride=${fp.ifEmpty { "default" }}")
            }
            patch.bool("globalSpeedCapEnabled", "global_speed_cap_enabled")?.let {
                next = next.copy(globalSpeedCapEnabled = it); changed.add("globalSpeedCapEnabled=$it")
            }
            patch.double("globalDownRate", "global_down_rate")?.takeIf { it > 0.05 }?.let {
                next = next.copy(globalDownRate = it); changed.add("globalDownRate=$it")
            }
            patch.double("globalUpRate", "global_up_rate")?.takeIf { it > 0.05 }?.let {
                next = next.copy(globalUpRate = it); changed.add("globalUpRate=$it")
            }
            patch.str("globalSpeedUnit", "global_speed_unit")?.trim()?.let { rawUnit ->
                val unit = if (rawUnit.equals("MB/s", true)) "MB/s" else "Mbps"
                next = next.copy(globalSpeedUnit = unit); changed.add("globalSpeedUnit=$unit")
            }
            patch.bool("warpChainEnabled", "warp_chain_enabled")?.let {
                next = next.copy(warpChainEnabled = it); changed.add("warpChainEnabled=$it")
            }
            if (patch.has("warpProfileId") || patch.has("warp_profile_id")) {
                val rawWarpId = (patch.str("warpProfileId", "warp_profile_id") ?: "").trim()
                val resolvedId = if (rawWarpId.isEmpty()) "" else (findProfileByIdOrName(rawWarpId)?.id ?: rawWarpId)
                next = next.copy(warpProfileId = resolvedId)
                changed.add("warpProfileId=${resolvedId.ifEmpty { "auto" }}")
            }
            patch.str("warpCleanMode", "warp_clean_mode")?.trim()?.lowercase()?.takeIf {
                it in setOf("google_ai", "google_all", "off")
            }?.let {
                next = next.copy(warpCleanMode = it); changed.add("warpCleanMode=$it")
            }
            next
        }

        val updated = AppRepository.engineSettings.value
        var liveCapUpdated = false
        if (updated.globalSpeedCapEnabled && ModBoxVpnService.isGlobalCapLive()) {
            liveCapUpdated = ModBoxVpnService.updateLiveGlobalCap(
                updated.globalDownRate,
                updated.globalUpRate,
                updated.globalSpeedUnit
            )
        }
        val isConnected = AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED
        val res = JsonObject().apply {
            addProperty("ok", true)
            add("updatedFields", gson.toJsonTree(changed))
            addProperty("liveSpeedCapUpdated", liveCapUpdated)
            addProperty("reconnectRecommended", isConnected && !liveCapUpdated)
            add("engineSettings", gson.toJsonTree(updated))
        }
        val summary = if (changed.isEmpty()) "No EngineSettings fields changed" else "Updated ${changed.joinToString(", ")}"
        return Triple(res, true, summary)
    }

    private suspend fun toolGenerateCloudflareWarp(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val name = (args.str("name") ?: "").trim()
        val rawDetourPresent = args.has("detour_profile_id") || args.has("detourProfileId")
        val rawDetour = args.str("detour_profile_id", "detourProfileId")?.trim()
        val detourProfileId = when {
            !rawDetourPresent || rawDetour == null -> WarpGenerator.ACTIVE_DETOUR_ID
            rawDetour.isEmpty() || rawDetour.equals("none", true) || rawDetour.equals("direct", true) -> ""
            rawDetour == WarpGenerator.ACTIVE_DETOUR_ID || rawDetour.equals("active", true) -> WarpGenerator.ACTIVE_DETOUR_ID
            else -> {
                val found = findProfileByIdOrName(rawDetour)
                    ?: return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "Detour profile not found: $rawDetour")
                        },
                        false,
                        "Detour profile not found"
                    )
                found.id
            }
        }
        val port = (args.int("port") ?: WarpGenerator.DEFAULT_PORT).takeIf { it in 1..65535 }
            ?: WarpGenerator.DEFAULT_PORT
        val endpointIp = (args.str("endpoint_ip", "endpointIp", "endpoint") ?: "").trim()
        val enableAllTraffic = args.bool("enable_all_traffic", "enableAllTraffic") ?: false

        val genResult = WarpGenerator.generateAndSaveWarpProfile(
            name = name,
            detourProfileId = detourProfileId,
            port = port,
            endpointIp = endpointIp
        )
        val created = genResult.getOrElse { err ->
            val msg = err.message ?: "Cloudflare WARP generation failed"
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", msg)
                },
                false,
                "WARP generation failed"
            )
        }

        if (enableAllTraffic) {
            AppRepository.updateEngineSettings { cur ->
                cur.copy(warpChainEnabled = true, warpProfileId = created.id)
            }
        } else if (AppRepository.engineSettings.value.warpProfileId.isBlank()) {
            AppRepository.updateEngineSettings { cur ->
                cur.copy(warpProfileId = created.id)
            }
        }

        val eng = AppRepository.engineSettings.value
        val selected = AppRepository.getSelectedProfile()
        val warning = when {
            enableAllTraffic && selected?.protocol?.equals("ssh", ignoreCase = true) == true ->
                "Active primary server '${selected.name}' is SSH (TCP-only) and cannot carry WireGuard/WARP UDP packets."
            enableAllTraffic && selected?.id == created.id ->
                "Generated WARP profile is currently the selected primary profile (1-Hop); select another primary server to chain."
            else -> null
        }

        val res = JsonObject().apply {
            addProperty("ok", true)
            add("profile", JsonObject().apply {
                addProperty("id", created.id)
                addProperty("name", created.name)
                addProperty("protocol", created.protocol)
                addProperty("server", created.server)
                addProperty("port", created.port)
                addProperty("isWarp", true)
                addProperty("detourProfileId", detourProfileId)
            })
            addProperty("warpChainEnabled", eng.warpChainEnabled)
            addProperty("warpProfileId", eng.warpProfileId)
            addProperty("warpCleanMode", eng.warpCleanMode)
            addProperty("reconnectRecommended", AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED)
            if (warning != null) addProperty("warning", warning)
        }
        val summary = buildString {
            append("Generated ${created.name} (${created.server}:${created.port})")
            if (enableAllTraffic) append(" & enabled WARP Chain")
        }
        return Triple(res, true, summary)
    }

    private fun toolSetWarpChain(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val enabled = args.bool("enabled", "value")
            ?: return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Missing boolean 'enabled' parameter.")
                },
                false,
                "Missing 'enabled'"
            )

        val rawWarpQuery = args.str("warp_profile_id", "warpProfileId", "profile_id")?.trim()
        var chosenProfile: ServerProfile? = null
        if (!rawWarpQuery.isNullOrEmpty()) {
            chosenProfile = findProfileByIdOrName(rawWarpQuery)
                ?: return Triple(
                    JsonObject().apply {
                        addProperty("ok", false)
                        addProperty("error", "WARP profile not found: $rawWarpQuery")
                    },
                    false,
                    "WARP profile not found"
                )
        }

        val rawCleanMode = args.str("warp_clean_mode", "warpCleanMode")?.trim()?.lowercase()
        if (!rawCleanMode.isNullOrEmpty() && rawCleanMode !in setOf("google_ai", "google_all", "off")) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Invalid warp_clean_mode '$rawCleanMode'. Use 'google_ai', 'google_all', or 'off'.")
                },
                false,
                "Invalid warp_clean_mode"
            )
        }

        val effectiveWarp = chosenProfile ?: AppRepository.resolveWarpProfile()
        if (enabled && effectiveWarp == null) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "No Cloudflare WARP profile exists yet. Call generate_cloudflare_warp first.")
                },
                false,
                "No WARP profile found"
            )
        }

        AppRepository.updateEngineSettings { cur ->
            val nextWarpId = when {
                chosenProfile != null -> chosenProfile.id
                enabled && cur.warpProfileId.isBlank() && effectiveWarp != null -> effectiveWarp.id
                else -> cur.warpProfileId
            }
            cur.copy(
                warpChainEnabled = enabled,
                warpProfileId = nextWarpId,
                warpCleanMode = rawCleanMode?.takeIf { it.isNotEmpty() } ?: cur.warpCleanMode
            )
        }

        val updated = AppRepository.engineSettings.value
        val resolvedAfter = AppRepository.resolveWarpProfile(updated)
        val primary = AppRepository.getSelectedProfile()
        val warning = when {
            enabled && primary?.protocol?.equals("ssh", ignoreCase = true) == true ->
                "Active primary server '${primary.name}' is SSH (TCP-only); switch to VLESS/VMess/Trojan/SS/Hy2/TUIC to chain WARP."
            enabled && primary != null && resolvedAfter != null && primary.id == resolvedAfter.id ->
                "Active primary server is already '${resolvedAfter.name}' (1-Hop)."
            else -> null
        }

        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("warpChainEnabled", updated.warpChainEnabled)
            addProperty("warpProfileId", updated.warpProfileId)
            addProperty("warpCleanMode", updated.warpCleanMode)
            addProperty("resolvedWarpProfileId", resolvedAfter?.id ?: "")
            addProperty("resolvedWarpProfileName", resolvedAfter?.name ?: "")
            addProperty("resolvedWarpEndpoint", resolvedAfter?.server ?: "")
            addProperty("primaryProfileName", primary?.name ?: "")
            addProperty("reconnectRecommended", AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED)
            if (warning != null) addProperty("warning", warning)
            add("engineSettings", gson.toJsonTree(updated))
        }
        val summary = if (enabled) {
            "Enabled global WARP Chain -> ${resolvedAfter?.name ?: "WARP"} (cleanMode=${updated.warpCleanMode})"
        } else {
            "Disabled global WARP Chain (1-Hop, cleanMode=${updated.warpCleanMode})"
        }
        return Triple(res, true, summary)
    }

    private suspend fun toolCheckChainHealth(): Triple<JsonObject, Boolean, String> {
        val health = WarpGenerator.checkActiveChainHealth()
        val eng = AppRepository.engineSettings.value
        val res = JsonObject().apply {
            addProperty("ok", health.ok)
            addProperty("exitIp", health.exitIp)
            addProperty("colo", health.colo)
            addProperty("loc", health.loc)
            addProperty("warp", health.warp)
            addProperty("googleGl", health.googleGl)
            addProperty("geminiStatus", health.geminiStatus)
            addProperty("chatgptStatus", health.chatgptStatus)
            addProperty("latencyMs", health.latencyMs)
            addProperty("isClean", health.isClean)
            addProperty("summary", health.summary)
            addProperty("warpChainEnabled", eng.warpChainEnabled)
            addProperty("warpCleanMode", eng.warpCleanMode)
            if (health.error.isNotBlank()) {
                addProperty("error", health.error)
            }
        }
        val summary = health.summary.ifBlank {
            if (health.ok) "Exit ${health.exitIp} (${health.colo})" else health.error.ifBlank { "Chain health check failed" }
        }
        return Triple(res, health.ok, summary)
    }

    private fun toolSwitchWarpEndpoint(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val rawQuery = args.str("profile_id", "profileId", "id", "name")?.trim().orEmpty()
        val endpointIp = args.str("endpoint_ip", "endpointIp", "ip", "endpoint")?.trim().orEmpty()
        val targetId = if (rawQuery.isNotEmpty()) {
            val found = findProfileByIdOrName(rawQuery)
                ?: return Triple(
                    JsonObject().apply {
                        addProperty("ok", false)
                        addProperty("error", "WARP profile not found: $rawQuery")
                    },
                    false,
                    "WARP profile not found"
                )
            found.id
        } else {
            ""
        }

        val switched = WarpGenerator.switchWarpEndpoint(
            profileId = targetId,
            newEndpointIp = endpointIp
        )
        val updated = switched.getOrElse { err ->
            val msg = err.message ?: "Failed to switch WARP endpoint"
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", msg)
                },
                false,
                "WARP endpoint switch failed"
            )
        }

        val res = JsonObject().apply {
            addProperty("ok", true)
            add("profile", JsonObject().apply {
                addProperty("id", updated.id)
                addProperty("name", updated.name)
                addProperty("protocol", updated.protocol)
                addProperty("server", updated.server)
                addProperty("port", updated.port)
            })
            addProperty("endpointIp", updated.server)
            addProperty("port", updated.port)
            add("cleanEndpointCandidates", gson.toJsonTree(WarpGenerator.CLEAN_ENDPOINT_CANDIDATES))
            addProperty("reconnectRecommended", AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED)
        }
        return Triple(res, true, "Switched ${updated.name} endpoint to ${updated.server}:${updated.port}")
    }

    private fun toolToggleModule(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val rawMod = (args.str("module", "name") ?: "").trim().lowercase()
        val enabled = args.bool("enabled", "value")
            ?: return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Missing boolean 'enabled' parameter.")
                },
                false,
                "Missing 'enabled'"
            )

        var matchedName = ""
        AppRepository.updateModules { cur ->
            when (rawMod) {
                "splittunnel", "split_tunnel", "split" -> { matchedName = "splitTunnel"; cur.copy(splitTunnel = enabled) }
                "trafficgraph", "traffic_graph", "graph" -> { matchedName = "trafficGraph"; cur.copy(trafficGraph = enabled) }
                "livelogs", "live_logs", "logs" -> { matchedName = "liveLogs"; cur.copy(liveLogs = enabled) }
                "autoupdater", "auto_updater", "updater", "updates" -> { matchedName = "autoUpdater"; cur.copy(autoUpdater = enabled) }
                "aiassistant", "ai_assistant", "ai" -> { matchedName = "aiAssistant"; cur.copy(aiAssistant = enabled) }
                else -> cur
            }
        }
        if (matchedName.isEmpty()) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Unknown module '$rawMod'. Use splitTunnel, trafficGraph, liveLogs, autoUpdater, or aiAssistant.")
                },
                false,
                "Unknown module"
            )
        }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("module", matchedName)
            addProperty("enabled", enabled)
            add("modules", gson.toJsonTree(AppRepository.modules.value))
        }
        return Triple(res, true, "Set $matchedName = $enabled")
    }

    private fun toolImportProfiles(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val raw = (args.str("raw_text", "text", "uri", "json") ?: "").trim()
        if (raw.isEmpty()) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "raw_text is empty.")
                },
                false,
                "Empty raw_text"
            )
        }
        val parsed = UriParser.parseText(raw)
        if (parsed.isEmpty()) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "No valid server URIs, Base64 subscriptions, or sing-box outbounds found in raw_text.")
                },
                false,
                "0 profiles parsed"
            )
        }
        val addedCount = AppRepository.addProfiles(parsed)
        val arr = JsonArray()
        for (p in parsed) {
            arr.add(JsonObject().apply {
                addProperty("id", p.id)
                addProperty("name", p.name)
                addProperty("protocol", p.protocol)
                addProperty("server", p.server)
                addProperty("port", p.port)
            })
        }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("importedCount", addedCount)
            add("importedProfiles", arr)
        }
        return Triple(res, true, "Imported $addedCount server profile(s)")
    }

    private fun toolUpsertProfile(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val existingId = args.str("id", "profile_id")?.trim()?.takeIf { it.isNotEmpty() }
        val existing = existingId?.let { AppRepository.getProfileById(it) }

        val outboundElem = args.get("outbound_json") ?: args.get("outboundJson") ?: args.get("outbound")
        val obObj: JsonObject = try {
            when {
                outboundElem != null && outboundElem.isJsonObject -> outboundElem.asJsonObject.deepCopy()
                outboundElem != null && outboundElem.isJsonPrimitive ->
                    JsonParser.parseString(outboundElem.asString).asJsonObject
                existing != null -> JsonParser.parseString(existing.outboundJson).asJsonObject
                else -> throw IllegalArgumentException("outbound_json is required.")
            }
        } catch (e: Exception) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Invalid outbound_json: ${e.message}")
                },
                false,
                "Invalid outbound_json"
            )
        }

        val protocol = (args.str("protocol") ?: obObj.str("type") ?: existing?.protocol ?: "vless").trim().lowercase()
        val wgPeer = if (protocol == "wireguard") {
            obObj.getAsJsonArray("peers")?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
        } else null
        val server = (args.str("server") ?: wgPeer?.str("address") ?: obObj.str("server") ?: existing?.server ?: "").trim()
        val port = (args.int("port") ?: wgPeer?.int("port") ?: obObj.int("server_port") ?: existing?.port ?: 443).coerceIn(1, 65535)
        val name = (args.str("name") ?: existing?.name ?: "${protocol.uppercase()} $server:$port").trim()
        val rawUri = args.str("raw_uri", "rawUri") ?: existing?.rawUri ?: ""

        if (server.isEmpty()) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Server host cannot be empty.")
                },
                false,
                "Missing server host"
            )
        }

        if (!obObj.has("type")) obObj.addProperty("type", protocol)
        if (protocol != "wireguard") {
            obObj.addProperty("server", server)
            obObj.addProperty("server_port", port)
        }

        val finalId = existing?.id ?: existingId ?: UUID.randomUUID().toString()
        if (args.has("detour_profile_id") || args.has("detourProfileId")) {
            val rawDetour = (args.str("detour_profile_id", "detourProfileId") ?: "").trim()
            when {
                rawDetour.isEmpty() || rawDetour.equals("none", true) || rawDetour.equals("direct", true) -> {
                    obObj.remove("_chain")
                }
                rawDetour == WarpGenerator.ACTIVE_DETOUR_ID || rawDetour.equals("active", true) -> {
                    obObj.add("_chain", JsonObject().apply {
                        addProperty("detour_profile_id", WarpGenerator.ACTIVE_DETOUR_ID)
                    })
                }
                else -> {
                    val targetHop = findProfileByIdOrName(rawDetour)
                        ?: return Triple(
                            JsonObject().apply {
                                addProperty("ok", false)
                                addProperty("error", "Detour profile not found: $rawDetour")
                            },
                            false,
                            "Detour profile not found"
                        )
                    if (targetHop.id == finalId) {
                        return Triple(
                            JsonObject().apply {
                                addProperty("ok", false)
                                addProperty("error", "A profile cannot detour through itself.")
                            },
                            false,
                            "Self-detour rejected"
                        )
                    }
                    obObj.add("_chain", JsonObject().apply {
                        addProperty("detour_profile_id", targetHop.id)
                    })
                }
            }
        }

        val saved = ServerProfile(
            id = finalId,
            name = name,
            protocol = protocol,
            server = server,
            port = port,
            rawUri = rawUri,
            outboundJson = prettyGson.toJson(obObj),
            subscriptionId = existing?.subscriptionId,
            latencyMs = existing?.latencyMs,
            addedAt = existing?.addedAt ?: System.currentTimeMillis()
        )
        AppRepository.upsertProfile(saved)

        val savedDetour = AppRepository.extractDetourProfileId(saved)
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("operation", if (existing != null) "updated" else "created")
            addProperty("id", saved.id)
            addProperty("name", saved.name)
            addProperty("protocol", saved.protocol)
            addProperty("server", saved.server)
            addProperty("port", saved.port)
            addProperty("isWarp", AppRepository.isWarpProfile(saved))
            addProperty("detourProfileId", savedDetour)
        }
        return Triple(res, true, "${if (existing != null) "Updated" else "Created"} profile ${saved.name}")
    }

    private fun toolDeleteProfile(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val query = args.str("profile_id", "id", "name")
        val target = findProfileByIdOrName(query)
            ?: return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Profile not found: ${query ?: "(empty)"}")
                },
                false,
                "Profile not found"
            )
        AppRepository.deleteProfile(target.id)
        val affectedSplitRules = AppRepository.splitTunnel.value.websites.count { it.targetProfileId == target.id }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("deletedId", target.id)
            addProperty("deletedName", target.name)
            addProperty("affectedSplitRules", affectedSplitRules)
        }
        return Triple(res, true, "Deleted profile ${target.name}")
    }

    private fun toolSetSplitTunnelMode(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val mode = (args.str("mode") ?: "").trim().lowercase()
        if (mode !in setOf("global", "bypass", "proxy_only")) {
            return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Invalid split tunnel mode '$mode'. Use global, bypass, or proxy_only.")
                },
                false,
                "Invalid split mode"
            )
        }
        AppRepository.updateSplitTunnel { it.copy(mode = mode) }
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("mode", mode)
            addProperty("reconnectRecommended", AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED)
        }
        return Triple(res, true, "Set split tunnel mode = $mode")
    }

    private fun inferMatchType(value: String, requested: String?): String {
        val req = (requested ?: "").trim().lowercase()
        if (req in setOf("domain", "domain_suffix", "domain_keyword", "ip_cidr", "rule_set")) {
            return req
        }
        val low = value.trim().lowercase()
        return when {
            low.startsWith("geosite:") || low.startsWith("geoip:") -> "rule_set"
            value.contains('/') || value.all { it.isDigit() || it == '.' } -> "ip_cidr"
            else -> "domain_suffix"
        }
    }

    private fun resolveActionAndTarget(
        rawAction: String?,
        rawTargetQuery: String?,
        fallbackAction: String = "direct",
        fallbackTargetId: String? = null
    ): Pair<String, ServerProfile?>? {
        val actInput = (rawAction ?: fallbackAction).trim()
        val action: String
        val targetQuery: String?
        if (actInput.startsWith("profile:", ignoreCase = true)) {
            action = "profile"
            targetQuery = actInput.substringAfter(':').trim().ifEmpty { rawTargetQuery }
        } else {
            action = actInput.lowercase()
            targetQuery = rawTargetQuery ?: fallbackTargetId
        }
        if (action !in setOf("direct", "proxy", "block", "mode", "profile")) return null
        if (action == "profile") {
            val target = findProfileByIdOrName(targetQuery) ?: return Pair("profile_missing", null)
            return Pair("profile", target)
        }
        return Pair(action, null)
    }

    private fun toolManageSplitWebsiteRule(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val op = (args.str("operation", "op", "action_type") ?: "").trim().lowercase()
        val idArg = args.str("id", "rule_id")?.trim()
        val valueArg = args.str("value", "domain", "pattern")?.trim()
        val curRules = AppRepository.splitTunnel.value.websites

        fun findRule(): WebsiteRule? =
            curRules.firstOrNull { !idArg.isNullOrBlank() && it.id == idArg }
                ?: curRules.firstOrNull { !valueArg.isNullOrBlank() && it.value.equals(valueArg, ignoreCase = true) }

        return when (op) {
            "add", "create" -> {
                val v = valueArg.orEmpty()
                if (v.isEmpty()) {
                    return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "Missing 'value' (domain, IP/CIDR, or geosite:name).")
                        },
                        false,
                        "Missing rule value"
                    )
                }
                val resolved = resolveActionAndTarget(
                    rawAction = args.str("action"),
                    rawTargetQuery = args.str("target_profile_id", "targetProfileId", "target_profile")
                ) ?: return Triple(
                    JsonObject().apply {
                        addProperty("ok", false)
                        addProperty("error", "Invalid action. Use direct, proxy, block, mode, or profile.")
                    },
                    false,
                    "Invalid rule action"
                )
                if (resolved.first == "profile_missing") {
                    return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "action='profile' requires a valid saved target_profile_id (or profile name).")
                        },
                        false,
                        "Missing target profile"
                    )
                }
                val matchType = inferMatchType(v, args.str("match_type", "matchType"))
                val enabled = args.bool("enabled") ?: true
                val newRule = WebsiteRule(
                    value = v,
                    matchType = matchType,
                    action = resolved.first,
                    enabled = enabled,
                    targetProfileId = resolved.second?.id
                )
                AppRepository.updateSplitTunnel { cur ->
                    cur.copy(websites = cur.websites.filterNot { it.value.equals(v, true) && it.matchType == matchType } + newRule)
                }
                val targetLabel = resolved.second?.let { " -> ${it.name}" } ?: " -> ${newRule.action.uppercase()}"
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    addProperty("operation", "add")
                    add("rule", gson.toJsonTree(newRule))
                    resolved.second?.let { addProperty("targetProfileName", it.name) }
                }
                Triple(res, true, "Added rule ${newRule.value}$targetLabel")
            }
            "update", "edit" -> {
                val existing = findRule()
                    ?: return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "Website rule not found by id or value.")
                        },
                        false,
                        "Rule not found"
                    )
                val newValue = valueArg?.takeIf { it.isNotEmpty() } ?: existing.value
                val newMatchType = if (args.has("match_type") || args.has("matchType")) {
                    inferMatchType(newValue, args.str("match_type", "matchType"))
                } else existing.matchType
                val resolved = resolveActionAndTarget(
                    rawAction = args.str("action"),
                    rawTargetQuery = args.str("target_profile_id", "targetProfileId", "target_profile"),
                    fallbackAction = existing.action,
                    fallbackTargetId = existing.targetProfileId
                ) ?: return Triple(
                    JsonObject().apply {
                        addProperty("ok", false)
                        addProperty("error", "Invalid rule action.")
                    },
                    false,
                    "Invalid rule action"
                )
                if (resolved.first == "profile_missing") {
                    return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "action='profile' requires a valid saved target_profile_id.")
                        },
                        false,
                        "Missing target profile"
                    )
                }
                val newEnabled = args.bool("enabled") ?: existing.enabled
                val updatedRule = existing.copy(
                    value = newValue,
                    matchType = newMatchType,
                    action = resolved.first,
                    enabled = newEnabled,
                    targetProfileId = resolved.second?.id
                )
                AppRepository.updateSplitTunnel { cur ->
                    cur.copy(websites = cur.websites.map { if (it.id == existing.id) updatedRule else it })
                }
                val targetLabel = resolved.second?.let { " -> ${it.name}" } ?: " -> ${updatedRule.action.uppercase()}"
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    addProperty("operation", "update")
                    add("rule", gson.toJsonTree(updatedRule))
                    resolved.second?.let { addProperty("targetProfileName", it.name) }
                }
                Triple(res, true, "Updated rule ${updatedRule.value}$targetLabel")
            }
            "toggle" -> {
                val existing = findRule()
                    ?: return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "Website rule not found.")
                        },
                        false,
                        "Rule not found"
                    )
                val nextEnabled = args.bool("enabled") ?: !existing.enabled
                val updatedRule = existing.copy(enabled = nextEnabled)
                AppRepository.updateSplitTunnel { cur ->
                    cur.copy(websites = cur.websites.map { if (it.id == existing.id) updatedRule else it })
                }
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    addProperty("operation", "toggle")
                    add("rule", gson.toJsonTree(updatedRule))
                }
                Triple(res, true, "${if (nextEnabled) "Enabled" else "Disabled"} rule ${updatedRule.value}")
            }
            "delete", "remove" -> {
                val existing = findRule()
                    ?: return Triple(
                        JsonObject().apply {
                            addProperty("ok", false)
                            addProperty("error", "Website rule not found.")
                        },
                        false,
                        "Rule not found"
                    )
                AppRepository.updateSplitTunnel { cur ->
                    cur.copy(websites = cur.websites.filterNot { it.id == existing.id })
                }
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    addProperty("operation", "delete")
                    addProperty("deletedId", existing.id)
                    addProperty("deletedValue", existing.value)
                }
                Triple(res, true, "Deleted rule ${existing.value}")
            }
            else -> Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Unsupported operation '$op'. Use add, update, toggle, or delete.")
                },
                false,
                "Invalid operation"
            )
        }
    }

    private fun toolManageSplitAppPackages(context: Context, args: JsonObject): Triple<JsonObject, Boolean, String> {
        val op = (args.str("operation", "op") ?: "").trim().lowercase()
        val rawPkgsElem = args.get("package_names") ?: args.get("packageNames") ?: args.get("packages")
        val pkgs = mutableListOf<String>()
        when {
            rawPkgsElem != null && rawPkgsElem.isJsonArray -> {
                rawPkgsElem.asJsonArray.forEach { if (it.isJsonPrimitive) pkgs.add(it.asString.trim()) }
            }
            rawPkgsElem != null && rawPkgsElem.isJsonPrimitive -> {
                val s = rawPkgsElem.asString.trim()
                if (s.startsWith("[")) {
                    runCatching {
                        JsonParser.parseString(s).asJsonArray.forEach {
                            if (it.isJsonPrimitive) pkgs.add(it.asString.trim())
                        }
                    }
                }
                if (pkgs.isEmpty()) {
                    s.split(',', '\n', ' ').map { it.trim() }.filter { it.isNotEmpty() }.forEach { pkgs.add(it) }
                }
            }
        }
        val cleanInput = pkgs.filter { it.isNotEmpty() && it != context.packageName }.distinct()

        when (op) {
            "add" -> AppRepository.updateSplitTunnel { cur ->
                cur.copy(appPackages = (cur.appPackages + cleanInput).distinct())
            }
            "remove", "delete" -> AppRepository.updateSplitTunnel { cur ->
                cur.copy(appPackages = cur.appPackages - cleanInput.toSet())
            }
            "replace", "set" -> AppRepository.updateSplitTunnel { cur ->
                cur.copy(appPackages = cleanInput)
            }
            "clear" -> AppRepository.updateSplitTunnel { cur ->
                cur.copy(appPackages = emptyList())
            }
            else -> return Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Unsupported operation '$op'. Use add, remove, replace, or clear.")
                },
                false,
                "Invalid operation"
            )
        }

        val updated = AppRepository.splitTunnel.value
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("operation", op)
            addProperty("mode", updated.mode)
            addProperty("count", updated.appPackages.size)
            add("appPackages", gson.toJsonTree(updated.appPackages))
        }
        return Triple(res, true, "Split apps ($op): ${updated.appPackages.size} package(s) selected")
    }

    private suspend fun toolManageUpdater(args: JsonObject): Triple<JsonObject, Boolean, String> {
        val action = (args.str("action", "operation") ?: "").trim().lowercase()
        return when (action) {
            "check_updates", "check" -> {
                val summary = UpdaterManager.checkAll()
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    add("summary", gson.toJsonTree(summary))
                }
                Triple(res, true, "Checked updates (sing-box ${summary.coreCurrent} -> ${summary.coreLatest})")
            }
            "refresh_rulesets", "refresh" -> {
                val result = UpdaterManager.refreshRuleSets()
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    addProperty("checked", result.checked)
                    addProperty("updated", result.updated)
                    add("errors", gson.toJsonTree(result.errors))
                    add("cachedRuleSets", gson.toJsonTree(AppRepository.listCachedRuleSets()))
                }
                Triple(res, true, "Refreshed ${result.checked} rule-set(s), ${result.updated} updated")
            }
            "update_settings", "settings" -> {
                val patch = args.get("patch")?.let { parseArgsObject(it) }?.takeIf { it.size() > 0 } ?: args
                AppRepository.updateUpdaterSettings { cur ->
                    var next = cur
                    patch.bool("autoCheck", "auto_check")?.let { next = next.copy(autoCheck = it) }
                    patch.bool("autoUpdateRulesets", "auto_update_rulesets")?.let { next = next.copy(autoUpdateRulesets = it) }
                    patch.int("checkIntervalHours", "check_interval_hours")?.takeIf { it in 1..720 }?.let {
                        next = next.copy(checkIntervalHours = it)
                    }
                    patch.bool("includePrerelease", "include_prerelease")?.let { next = next.copy(includePrerelease = it) }
                    patch.str("appRepo", "app_repo")?.let { next = next.copy(appRepo = it.trim()) }
                    next
                }
                val res = JsonObject().apply {
                    addProperty("ok", true)
                    add("updaterSettings", gson.toJsonTree(AppRepository.updaterSettings.value))
                }
                Triple(res, true, "Updated auto-updater settings")
            }
            else -> Triple(
                JsonObject().apply {
                    addProperty("ok", false)
                    addProperty("error", "Unsupported manage_updater action '$action'. Use check_updates, refresh_rulesets, or update_settings.")
                },
                false,
                "Invalid updater action"
            )
        }
    }

    private fun toolClearLogs(): Triple<JsonObject, Boolean, String> {
        AppRepository.clearLogs()
        val res = JsonObject().apply {
            addProperty("ok", true)
            addProperty("cleared", true)
        }
        return Triple(res, true, "Cleared live logs")
    }
}
