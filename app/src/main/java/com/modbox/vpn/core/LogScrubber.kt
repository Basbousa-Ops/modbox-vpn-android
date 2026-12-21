package com.modbox.vpn.core

object LogScrubber {
    private const val REDACTED = "<REDACTED>"
    private const val REDACTED_TOKEN = "<REDACTED_TOKEN>"
    private const val REDACTED_EMAIL = "<REDACTED_EMAIL>"

    private val SENSITIVE_KEY_PATTERN = listOf(
        "password",
        "uuid",
        "private_key_passphrase",
        "private_key",
        "pre_shared_key",
        "secret",
        "auth_str",
        "auth",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "x-api-key",
        "proxy-authorization",
        "x-modbox-ingest-key"
    ).joinToString("|") { Regex.escape(it) }

    // 1a. JSON string key-value pairs: "password": "value"
    private val JSON_SECRET_REGEX = Regex(
        pattern = """("(?:$SENSITIVE_KEY_PATTERN)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")""",
        option = RegexOption.IGNORE_CASE
    )

    // 1b. Key-value / header pairs: password=value, X-ModBox-Ingest-Key: value
    private val KV_SECRET_REGEX = Regex(
        pattern = """(?<![A-Za-z0-9_-])($SENSITIVE_KEY_PATTERN)(\s*[:=]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;\}\]]+))""",
        option = RegexOption.IGNORE_CASE
    )

    // 2. Bearer / Basic / API / GitHub tokens
    private val BEARER_OR_BASIC_TOKEN_REGEX = Regex(
        pattern = """\b(Bearer|Basic)(\s+)[A-Za-z0-9._~+/=-]+""",
        option = RegexOption.IGNORE_CASE
    )
    private val GITHUB_TOKEN_REGEX = Regex("""\b(?:ghp|github_pat)_[A-Za-z0-9_]+\b""")
    private val SK_TOKEN_REGEX = Regex("""\bsk-[A-Za-z0-9_-]+\b""")

    // 3. Inline URL credentials: https://user:pass@host
    private val INLINE_URL_CRED_REGEX = Regex(
        pattern = """(https?://)[^\s:@]+:[^\s@]+@""",
        option = RegexOption.IGNORE_CASE
    )

    // 4. Proxy/VPN URIs
    private val PROXY_URI_REGEX = Regex(
        pattern = """\b(vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|wg|ssh)://[^\s"'<>\]\)]+""",
        option = RegexOption.IGNORE_CASE
    )

    // 5. Email addresses
    private val EMAIL_REGEX = Regex("""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b""")

    // 6. Windows user profile paths (C:\Users\username or C:/Users/username)
    private val WINDOWS_USER_PATH_REGEX = Regex(
        pattern = """([A-Za-z]:[\\/])Users([\\/])[^\\/\s"']+""",
        option = RegexOption.IGNORE_CASE
    )

    fun scrub(input: String): String {
        if (input.isEmpty()) return input
        var out = input

        // Proxy/VPN URIs and inline URL credentials first so user:pass@host isn't partially matched as email
        out = PROXY_URI_REGEX.replace(out) { m -> "${m.groupValues[1]}://$REDACTED" }
        out = INLINE_URL_CRED_REGEX.replace(out) { m -> "${m.groupValues[1]}$REDACTED@" }

        // Bearer/Basic & known token prefixes
        out = BEARER_OR_BASIC_TOKEN_REGEX.replace(out) { m -> "${m.groupValues[1]}${m.groupValues[2]}$REDACTED" }
        out = GITHUB_TOKEN_REGEX.replace(out, REDACTED_TOKEN)
        out = SK_TOKEN_REGEX.replace(out, REDACTED_TOKEN)

        // JSON & key-value secrets
        out = JSON_SECRET_REGEX.replace(out) { m -> "${m.groupValues[1]}$REDACTED${m.groupValues[3]}" }
        out = KV_SECRET_REGEX.replace(out) { m ->
            val key = m.groupValues[1]
            val sep = m.groupValues[2]
            val quotedDouble = m.groupValues[3]
            val quotedSingle = m.groupValues[4]
            val unquoted = m.groupValues[5]
            when {
                m.groups[3] != null && quotedDouble.isNotEmpty() -> "$key$sep\"$REDACTED\""
                m.groups[4] != null && quotedSingle.isNotEmpty() -> "$key$sep'$REDACTED'"
                unquoted.equals("Bearer", ignoreCase = true) || unquoted.equals("Basic", ignoreCase = true) -> m.value
                else -> "$key$sep$REDACTED"
            }
        }

        // Email addresses
        out = EMAIL_REGEX.replace(out, REDACTED_EMAIL)

        // Windows user profile paths
        out = WINDOWS_USER_PATH_REGEX.replace(out) { m -> "${m.groupValues[1]}Users${m.groupValues[2]}$REDACTED" }

        return out
    }

    fun scrubLines(lines: List<String>): List<String> = lines.map { scrub(it) }
}
