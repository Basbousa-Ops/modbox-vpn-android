package com.modbox.vpn.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object ModBoxColors {
    val Bg = Color(0xFF080A0F)
    val BgElevated = Color(0xFF0D1018)
    val Card = Color(0xFF131824)
    val CardGlass = Color(0xCC141926)
    val CardSubtle = Color(0xFF0F141F)
    val CardHover = Color(0xFF1B2233)
    val Border = Color(0x16FFFFFF)
    val BorderStrong = Color(0x2AFFFFFF)
    val HighlightTop = Color(0x12FFFFFF)
    val TextPrimary = Color(0xFFF8FAFC)
    val TextMuted = Color(0xFF94A3B8)
    val Green = Color(0xFF22C55E)
    val Red = Color(0xFFEF4444)
    val Blue = Color(0xFF38BDF8)
    val Amber = Color(0xFFF59E0B)
    val Gold = Color(0xFFE5B84B)
    val Emerald = Color(0xFF10B981)
    val Sapphire = Color(0xFF38BDF8)
    val Ruby = Color(0xFFF43F5E)
}

fun accentForTheme(themeKey: String): Color = when (themeKey) {
    "emerald-velvet" -> ModBoxColors.Emerald
    "midnight-sapphire" -> ModBoxColors.Sapphire
    "crimson-ruby" -> ModBoxColors.Ruby
    else -> ModBoxColors.Gold
}

@Composable
fun ModBoxTheme(themeKey: String = "obsidian-gold", content: @Composable () -> Unit) {
    val accent = accentForTheme(themeKey)
    val scheme = darkColorScheme(
        primary = accent,
        onPrimary = Color(0xFF0B0D12),
        secondary = ModBoxColors.Blue,
        secondaryContainer = accent.copy(alpha = 0.18f),
        onSecondaryContainer = accent,
        background = ModBoxColors.Bg,
        surface = ModBoxColors.BgElevated,
        surfaceVariant = ModBoxColors.Card,
        surfaceContainer = ModBoxColors.BgElevated,
        surfaceContainerHigh = ModBoxColors.Card,
        onBackground = ModBoxColors.TextPrimary,
        onSurface = ModBoxColors.TextPrimary,
        onSurfaceVariant = ModBoxColors.TextMuted,
        outline = ModBoxColors.Border,
        outlineVariant = ModBoxColors.Border,
        error = ModBoxColors.Red
    )
    MaterialTheme(colorScheme = scheme, content = content)
}
