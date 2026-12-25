package com.modbox.vpn

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.modbox.vpn.core.UpdaterManager
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.ui.screens.*
import com.modbox.vpn.ui.theme.ModBoxColors
import com.modbox.vpn.ui.theme.ModBoxTheme
import com.modbox.vpn.vpn.ModBoxTileService
import com.modbox.vpn.vpn.ModBoxVpnService
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

private enum class NavDest(@StringRes val labelRes: Int, val icon: ImageVector) {
    DASHBOARD(R.string.nav_home, Icons.Rounded.Shield),
    SERVERS(R.string.nav_servers, Icons.Rounded.Dns),
    SPLIT(R.string.nav_split, Icons.AutoMirrored.Rounded.AltRoute),
    SETTINGS(R.string.nav_settings, Icons.Rounded.Tune)
}

private enum class SettingsSubPage {
    AI, UPDATES, LOGS
}

class MainActivity : AppCompatActivity() {

    private var pendingConnect = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK && pendingConnect) {
            pendingConnect = false
            ModBoxVpnService.startConnect(this)
        } else {
            pendingConnect = false
            AppRepository.addLog("VPN", "VPN consent was not granted.")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
        super.onCreate(savedInstanceState)
        AppRepository.init(applicationContext)
        requestNotificationPermissionIfNeeded()
        requestBatteryOptimizationExemptionIfNeeded()

        setContent {
            // Only collect the lightweight theme & language fields at root so background
            // traffic/log updates never trigger root-level recompositions.
            val themeKey by remember {
                AppRepository.engineSettings.map { it.theme }.distinctUntilChanged()
            }.collectAsStateWithLifecycle(initialValue = AppRepository.engineSettings.value.theme)

            val savedLangTag by remember {
                AppRepository.engineSettings.map { it.appLanguage }.distinctUntilChanged()
            }.collectAsStateWithLifecycle(initialValue = AppRepository.engineSettings.value.appLanguage)

            val snackbarHostState = remember { SnackbarHostState() }
            val scope = rememberCoroutineScope()
            fun toast(msg: String) {
                scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
            }

            // Wait for non-blocking IO initialization, sync persisted app locale if needed,
            // and run periodic update check off the UI thread.
            LaunchedEffect(Unit) {
                AppRepository.awaitInitialized()
                val persistedLang = AppRepository.engineSettings.value.appLanguage
                val activeLocales = AppCompatDelegate.getApplicationLocales()
                if (activeLocales.isEmpty && (persistedLang == "en" || persistedLang == "ar")) {
                    applyApplicationLocale(persistedLang)
                }

                launch { AppRepository.refreshPresets() }

                val s = AppRepository.updaterSettings.value
                val intervalMs = s.checkIntervalHours.coerceAtLeast(1) * 3_600_000L
                val appUpgraded = s.lastCheckedAppVersionCode != BuildConfig.VERSION_CODE
                if (s.autoCheck && (appUpgraded || System.currentTimeMillis() - s.lastCheckedAt > intervalMs)) {
                    UpdaterManager.checkAll(applicationContext)
                    if (s.autoUpdateRulesets) {
                        UpdaterManager.refreshRuleSets()
                    }
                }
            }

            val visibleTabs = remember {
                listOf(NavDest.DASHBOARD, NavDest.SERVERS, NavDest.SPLIT, NavDest.SETTINGS)
            }
            var currentTab by remember { mutableStateOf(NavDest.DASHBOARD) }
            var settingsSubPage by remember { mutableStateOf<SettingsSubPage?>(null) }
            var dismissedUpdateVersion by remember { mutableStateOf<String?>(null) }
            val isWide = LocalConfiguration.current.screenWidthDp >= 600

            BackHandler(enabled = currentTab == NavDest.SETTINGS && settingsSubPage != null) {
                settingsSubPage = null
            }

            val activeLocaleTag = remember(savedLangTag) {
                val appLocales = AppCompatDelegate.getApplicationLocales()
                when {
                    !appLocales.isEmpty -> {
                        val tag = appLocales.toLanguageTags()
                        if (tag.startsWith("ar", ignoreCase = true)) "ar" else "en"
                    }
                    savedLangTag == "en" || savedLangTag == "ar" -> savedLangTag
                    else -> "auto"
                }
            }

            fun toggleVpn() {
                val phase = AppRepository.vpnState.value.phase
                val isVpnActive = phase == ConnectionPhase.CONNECTED || phase == ConnectionPhase.CONNECTING
                if (isVpnActive) {
                    ModBoxVpnService.startDisconnect(this@MainActivity)
                } else {
                    if (AppRepository.getSelectedProfile() == null) {
                        toast(getString(R.string.toast_import_server_first))
                        currentTab = NavDest.SERVERS
                        return
                    }
                    val prep = VpnService.prepare(this@MainActivity)
                    if (prep != null) {
                        pendingConnect = true
                        vpnPermissionLauncher.launch(prep)
                    } else {
                        ModBoxVpnService.startConnect(this@MainActivity)
                    }
                }
            }

            ModBoxTheme(themeKey = themeKey) {
                Scaffold(
                    containerColor = ModBoxColors.Bg,
                    contentWindowInsets = WindowInsets.systemBars.union(WindowInsets.displayCutout),
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    bottomBar = {
                        if (!isWide) {
                            Column {
                                HorizontalDivider(thickness = 1.dp, color = ModBoxColors.Border)
                                NavigationBar(
                                    containerColor = ModBoxColors.BgElevated,
                                    tonalElevation = 0.dp
                                ) {
                                    val accent = MaterialTheme.colorScheme.primary
                                    visibleTabs.forEach { dest ->
                                        val label = stringResource(dest.labelRes)
                                        NavigationBarItem(
                                            selected = currentTab == dest,
                                            onClick = {
                                                if (dest != NavDest.SETTINGS) settingsSubPage = null
                                                else if (currentTab == NavDest.SETTINGS) settingsSubPage = null
                                                currentTab = dest
                                            },
                                            colors = NavigationBarItemDefaults.colors(
                                                selectedIconColor = accent,
                                                selectedTextColor = accent,
                                                indicatorColor = accent.copy(alpha = 0.14f),
                                                unselectedIconColor = ModBoxColors.TextMuted,
                                                unselectedTextColor = ModBoxColors.TextMuted
                                            ),
                                            icon = {
                                                Icon(
                                                    imageVector = dest.icon,
                                                    contentDescription = label,
                                                    modifier = Modifier.size(22.dp)
                                                )
                                            },
                                            label = {
                                                Text(
                                                    text = label,
                                                    fontSize = 11.sp,
                                                    fontWeight = if (currentTab == dest) FontWeight.SemiBold else FontWeight.Normal,
                                                    maxLines = 1,
                                                    softWrap = false,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            },
                                            alwaysShowLabel = true
                                        )
                                    }
                                }
                            }
                        }
                    }
                ) { innerPadding ->
                    Row(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                            .consumeWindowInsets(innerPadding)
                            .background(ModBoxColors.Bg)
                    ) {
                        if (isWide) {
                            NavigationRail(
                                containerColor = ModBoxColors.BgElevated,
                                windowInsets = WindowInsets(0, 0, 0, 0),
                                header = {
                                    Column(
                                        modifier = Modifier.padding(vertical = 12.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally
                                    ) {
                                        Icon(
                                            Icons.Rounded.Shield,
                                            contentDescription = stringResource(R.string.app_name),
                                            tint = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.size(30.dp)
                                        )
                                        Text(
                                            text = "ModBox",
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = ModBoxColors.TextPrimary
                                        )
                                    }
                                }
                            ) {
                                Column(
                                    modifier = Modifier.verticalScroll(rememberScrollState()),
                                    horizontalAlignment = Alignment.CenterHorizontally
                                ) {
                                    visibleTabs.forEach { dest ->
                                        val label = stringResource(dest.labelRes)
                                        NavigationRailItem(
                                            selected = currentTab == dest,
                                            onClick = {
                                                if (dest != NavDest.SETTINGS) settingsSubPage = null
                                                else if (currentTab == NavDest.SETTINGS) settingsSubPage = null
                                                currentTab = dest
                                            },
                                            icon = { Icon(dest.icon, contentDescription = label) },
                                            label = { Text(label, fontSize = 11.sp, maxLines = 1) }
                                        )
                                    }
                                }
                            }
                        }

                        Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                            when (currentTab) {
                                NavDest.DASHBOARD -> DashboardScreen(
                                    onToggleVpn = { toggleVpn() },
                                    onOpenServers = { currentTab = NavDest.SERVERS },
                                    onOpenSplit = { currentTab = NavDest.SPLIT },
                                    onOpenSettings = { currentTab = NavDest.SETTINGS },
                                    dismissedUpdateVersion = dismissedUpdateVersion,
                                    onDismissUpdateBanner = { dismissedUpdateVersion = it },
                                    onToast = ::toast
                                )
                                NavDest.SERVERS -> ServersScreen(
                                    onSelectProfile = { profile ->
                                        AppRepository.selectProfile(profile.id)
                                        toast(getString(R.string.toast_selected_fmt, profile.name))
                                        val phase = AppRepository.vpnState.value.phase
                                        if (phase == ConnectionPhase.CONNECTED || phase == ConnectionPhase.CONNECTING) {
                                            ModBoxVpnService.startReconnect(this@MainActivity)
                                        }
                                    },
                                    onReconnect = {
                                        ModBoxVpnService.startReconnect(this@MainActivity)
                                        toast(getString(R.string.toast_reconnecting_server))
                                    },
                                    onToast = ::toast
                                )
                                NavDest.SPLIT -> SplitTunnelScreen(
                                    onReconnect = {
                                        ModBoxVpnService.startReconnect(this@MainActivity)
                                        toast(getString(R.string.toast_reconnecting_split))
                                    },
                                    onToast = ::toast
                                )
                                NavDest.SETTINGS -> when (settingsSubPage) {
                                    SettingsSubPage.AI -> AiAssistantScreen(
                                        onToast = ::toast,
                                        onBack = { settingsSubPage = null }
                                    )
                                    SettingsSubPage.UPDATES -> UpdatesScreen(
                                        onReconnect = {
                                            ModBoxVpnService.startReconnect(this@MainActivity)
                                            toast(getString(R.string.toast_reconnecting_rulesets))
                                        },
                                        onToast = ::toast,
                                        onBack = { settingsSubPage = null }
                                    )
                                    SettingsSubPage.LOGS -> LogsScreen(
                                        onToast = ::toast,
                                        onBack = { settingsSubPage = null }
                                    )
                                    null -> SettingsScreen(
                                        currentLanguageTag = activeLocaleTag,
                                        onSelectLanguage = { tag ->
                                            AppRepository.updateEngineSettings { it.copy(appLanguage = tag) }
                                            applyApplicationLocale(tag)
                                            ModBoxTileService.requestUpdate(this@MainActivity)
                                        },
                                        onOpenAi = { settingsSubPage = SettingsSubPage.AI },
                                        onOpenUpdates = { settingsSubPage = SettingsSubPage.UPDATES },
                                        onOpenLogs = { settingsSubPage = SettingsSubPage.LOGS },
                                        onReconnect = {
                                            ModBoxVpnService.startReconnect(this@MainActivity)
                                            toast(getString(R.string.toast_reconnecting_settings))
                                        },
                                        onToast = ::toast
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun applyApplicationLocale(tag: String) {
        val locales = when (tag) {
            "en" -> LocaleListCompat.forLanguageTags("en")
            "ar" -> LocaleListCompat.forLanguageTags("ar")
            else -> LocaleListCompat.getEmptyLocaleList()
        }
        AppCompatDelegate.setApplicationLocales(locales)
    }

    private fun requestBatteryOptimizationExemptionIfNeeded() {
        try {
            val prefs = getSharedPreferences("modbox_prefs", MODE_PRIVATE)
            if (prefs.getBoolean("battery_opt_prompted", false)) return
            val pm = getSystemService(POWER_SERVICE) as? PowerManager ?: return
            if (!pm.isIgnoringBatteryOptimizations(packageName)) {
                prefs.edit().putBoolean("battery_opt_prompted", true).apply()
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            }
        } catch (_: Exception) {
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
