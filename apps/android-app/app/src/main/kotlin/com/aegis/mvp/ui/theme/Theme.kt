package com.aegis.mvp.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val AegisDark = darkColorScheme(
    primary = Color(0xFFE0E4EA),
    onPrimary = Color(0xFF0E1116),
    background = Color(0xFF0E1116),
    surface = Color(0xFF14181E),
    error = Color(0xFFE05656),
)

private val AegisLight = lightColorScheme(
    primary = Color(0xFF0E1116),
    onPrimary = Color(0xFFE0E4EA),
    background = Color(0xFFF7F8FA),
    surface = Color(0xFFFFFFFF),
    error = Color(0xFFB0151B),
)

@Composable
fun AegisTheme(content: @Composable () -> Unit) {
    val colors = if (isSystemInDarkTheme()) AegisDark else AegisLight
    MaterialTheme(colorScheme = colors, content = content)
}
