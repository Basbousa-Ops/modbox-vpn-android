package com.modbox.vpn.ui.screens

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.modbox.vpn.BuildConfig
import com.modbox.vpn.R
import com.modbox.vpn.core.UpdaterManager
import com.modbox.vpn.core.WifiSsidMonitor
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.LogEntry
import com.modbox.vpn.ui.components.*
import com.modbox.vpn.ui.theme.ModBoxColors
import com.modbox.vpn.vpn.ModBoxVpnService
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private data class KeyedLogEntry(
    val key: String,
    val entry: LogEntry
)

@Composable
fun LogsScreen(
    onToast: (String) -> Unit,
    onBack: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val res = context.resources
    val logs by AppRepository.logs.collectAsStateWithLifecycle()

    var query by remember { mutableStateOf("") }
    var paused by remember { mutableStateOf(false) }
    var frozenLogs by remember { mutableStateOf(logs) }
    if (!paused) frozenLogs = logs

    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    val filtered = remember(frozenLogs, query) {
        val q = query.trim().lowercase(Locale.getDefault())
        val base = if (q.isEmpty()) frozenLogs else frozenLogs.filter {
            it.source.lowercase(Locale.US).contains(q) || it.message.lowercase(Locale.getDefault()).contains(q)
        }
        val counts = HashMap<String, Int>(base.size)
        base.asReversed().map { item ->
            val sig = "${item.timestamp}_${item.source}_${item.message.hashCode()}"
            val seq = (counts[sig] ?: 0) + 1
            counts[sig] = seq
            KeyedLogEntry(key = "${sig}_$seq", entry = item)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        if (onBack != null) {
            SubScreenTopBar(
                title = stringResource(R.string.logs_title),
                onBack = onBack
            )
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = if (onBack != null) 6.dp else 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (onBack == null) {
                    Text(
                        text = stringResource(R.string.logs_title),
                        fontSize = 24.sp,
                        fontWeight = FontWeight.Bold,
                        color = ModBoxColors.TextPrimary
                    )
                } else {
                    Spacer(Modifier.width(1.dp))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = { paused = !paused }) {
                        Text(stringResource(if (paused) R.string.logs_resume else R.string.logs_pause))
                    }
                    OutlinedButton(onClick = {
                        val text = filtered.asReversed().joinToString("\n") {
                            "[${timeFmt.format(Date(it.entry.timestamp))}] [${it.entry.source}] ${it.entry.message}"
                        }
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("ModBox Logs", text))
                        onToast(res.getString(R.string.toast_logs_copied_fmt, filtered.size))
                    }) {
                        Text(stringResource(R.string.action_copy))
                    }
                    OutlinedButton(onClick = { AppRepository.clearLogs() }) {
                        Text(stringResource(R.string.action_clear))
                    }
                }
            }

            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text(stringResource(R.string.logs_filter_hint)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
            ) {
                if (filtered.isEmpty()) {
                    Box(
                        modifier = Modifier.fillMaxSize().padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = stringResource(R.string.logs_empty),
                            color = ModBoxColors.TextMuted,
                            fontSize = 13.sp
                        )
                    }
                } else {
                    LazyColumn(
                        contentPadding = PaddingValues(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(filtered, key = { it.key }) { item ->
                            val entry = item.entry
                            val tagColor = when (entry.source) {
                                "ERROR" -> ModBoxColors.Red
                                "VPN", "TUN" -> ModBoxColors.Green
                                "UPDATER" -> ModBoxColors.Blue
                                else -> MaterialTheme.colorScheme.primary
                            }
                            LtrText(
                                text = "${timeFmt.format(Date(entry.timestamp))} [${entry.source}] ${entry.message}",
                                color = if (entry.source == "ERROR") ModBoxColors.Red else ModBoxColors.TextPrimary,
                                fontSize = 11.5.sp,
                                fontFamily = FontFamily.Monospace
                            )
                            HorizontalDivider(color = tagColor.copy(alpha = 0.08f))
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun UpdatesScreen(
    onReconnect: () -> Unit,
    onToast: (String) -> Unit,
    onBack: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val res = context.resources
    val scope = rememberCoroutineScope()
    val accent = MaterialTheme.colorScheme.primary

    val settings by AppRepository.updaterSettings.collectAsStateWithLifecycle()
    val summary by AppRepository.updateSummary.collectAsStateWithLifecycle()
    val isConnected by remember {
        AppRepository.vpnState
            .map { it.phase == ConnectionPhase.CONNECTED || it.phase == ConnectionPhase.CONNECTING }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.phase.let {
            it == ConnectionPhase.CONNECTED || it == ConnectionPhase.CONNECTING
        }
    )

    var busy by remember { mutableStateOf(false) }
    var busyLabel by remember { mutableStateOf("") }
    var appUpdateUrlInput by remember(settings.appUpdateUrl) {
        mutableStateOf(settings.appUpdateUrl.ifBlank { UpdaterManager.DEFAULT_APP_UPDATE_URL })
    }
    val fmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

    val checkingLabel = stringResource(R.string.updates_checking)
    val downloadingLabel = stringResource(R.string.updates_downloading)
    val updatingLabel = stringResource(R.string.updates_updating)
    val refreshingLabel = stringResource(R.string.updates_refreshing)

    Column(modifier = Modifier.fillMaxSize()) {
        if (onBack != null) {
            SubScreenTopBar(
                title = stringResource(R.string.updates_title),
                onBack = onBack,
                trailing = {
                    Button(
                        enabled = !busy,
                        onClick = {
                            busy = true
                            busyLabel = checkingLabel
                            scope.launch {
                                val result = UpdaterManager.checkAll(context)
                                busy = false
                                onToast(
                                    if (result.errors.isEmpty()) res.getString(R.string.toast_updates_checked)
                                    else res.getString(R.string.toast_updates_warn_fmt, result.errors.size)
                                )
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                    ) {
                        Text(if (busy) busyLabel else stringResource(R.string.updates_check_now), fontWeight = FontWeight.SemiBold)
                    }
                }
            )
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (onBack == null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(stringResource(R.string.updates_title), fontSize = 24.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = stringResource(
                                R.string.updates_last_check_fmt,
                                BuildConfig.VERSION_NAME,
                                if (settings.lastCheckedAt > 0) fmt.format(Date(settings.lastCheckedAt))
                                else stringResource(R.string.updates_never)
                            ),
                            fontSize = 12.sp,
                            color = ModBoxColors.TextMuted
                        )
                    }
                    Button(
                        enabled = !busy,
                        onClick = {
                            busy = true
                            busyLabel = checkingLabel
                            scope.launch {
                                val result = UpdaterManager.checkAll(context)
                                busy = false
                                onToast(
                                    if (result.errors.isEmpty()) res.getString(R.string.toast_updates_checked)
                                    else res.getString(R.string.toast_updates_warn_fmt, result.errors.size)
                                )
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                    ) {
                        Text(if (busy) busyLabel else stringResource(R.string.updates_check_now), fontWeight = FontWeight.SemiBold)
                    }
                }
            } else {
                Text(
                    text = stringResource(
                        R.string.updates_last_check_fmt,
                        BuildConfig.VERSION_NAME,
                        if (settings.lastCheckedAt > 0) fmt.format(Date(settings.lastCheckedAt))
                        else stringResource(R.string.updates_never)
                    ),
                    fontSize = 12.sp,
                    color = ModBoxColors.TextMuted
                )
            }

            // ModBox VPN App (GitHub Releases)
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, accent.copy(alpha = 0.5f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier.weight(1f).padding(end = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(stringResource(R.string.updates_app_title), fontWeight = FontWeight.SemiBold)
                        val notesSuffix = if (summary.appNotes.isNotBlank()) " • ${summary.appNotes}" else ""
                        Text(
                            text = when {
                                summary.appUpdateAvailable -> stringResource(R.string.updates_app_available_fmt, BuildConfig.VERSION_NAME, summary.appLatest) + notesSuffix
                                summary.appLatest.isNotBlank() -> stringResource(R.string.updates_app_uptodate_fmt, BuildConfig.VERSION_NAME)
                                else -> stringResource(R.string.updates_app_installed_fmt, BuildConfig.VERSION_NAME)
                            },
                            fontSize = 12.sp,
                            color = if (summary.appUpdateAvailable) accent else ModBoxColors.TextMuted
                        )
                    }
                    Button(
                        enabled = !busy && summary.appDownloadUrl.isNotBlank(),
                        onClick = {
                            busy = true
                            busyLabel = downloadingLabel
                            scope.launch {
                                val result = UpdaterManager.downloadAndInstallApk(
                                    context.applicationContext,
                                    summary.appDownloadUrl,
                                    summary.appSha256
                                )
                                busy = false
                                onToast(result.getOrElse { it.message ?: "Update failed" })
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                    ) {
                        Text(
                            text = if (summary.appUpdateAvailable) stringResource(R.string.updates_btn_update_fmt, summary.appLatest)
                            else stringResource(R.string.updates_btn_install),
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            // sing-box Core
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier.weight(1f).padding(end = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(stringResource(R.string.updates_core_title_fmt, summary.coreSource), fontWeight = FontWeight.SemiBold)
                        Text(
                            text = when {
                                summary.coreLatest.isBlank() -> stringResource(R.string.updates_core_tap_fmt, summary.coreCurrent)
                                summary.coreUpdateAvailable -> stringResource(R.string.updates_core_avail_fmt, summary.coreCurrent, summary.coreLatest)
                                else -> stringResource(R.string.updates_uptodate_fmt, summary.coreCurrent)
                            },
                            fontSize = 12.sp,
                            color = if (summary.coreUpdateAvailable) ModBoxColors.Green else ModBoxColors.TextMuted
                        )
                    }
                    Button(
                        enabled = !busy,
                        onClick = {
                            busy = true
                            busyLabel = updatingLabel
                            scope.launch {
                                val result = UpdaterManager.updateSingboxCore(context, force = false)
                                busy = false
                                onToast(result.getOrElse { it.message ?: "Update failed" })
                                if (result.isSuccess && isConnected) onReconnect()
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                    ) {
                        Text(stringResource(R.string.updates_btn_update_core), fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            // usque WARP Core
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier.weight(1f).padding(end = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(stringResource(R.string.updates_usque_title_fmt, summary.usqueSource), fontWeight = FontWeight.SemiBold)
                        Text(
                            text = when {
                                summary.usqueLatest.isBlank() -> stringResource(R.string.updates_usque_desc_fmt, summary.usqueCurrent)
                                summary.usqueUpdateAvailable -> stringResource(R.string.updates_usque_avail_fmt, summary.usqueCurrent, summary.usqueLatest)
                                else -> stringResource(R.string.updates_uptodate_fmt, summary.usqueCurrent)
                            },
                            fontSize = 12.sp,
                            color = if (summary.usqueUpdateAvailable) ModBoxColors.Green else ModBoxColors.TextMuted
                        )
                    }
                    OutlinedButton(
                        enabled = !busy,
                        onClick = {
                            busy = true
                            busyLabel = updatingLabel
                            scope.launch {
                                val result = UpdaterManager.updateUsqueCore(context, force = false)
                                busy = false
                                onToast(result.getOrElse { it.message ?: "Update failed" })
                                if (result.isSuccess && isConnected) onReconnect()
                            }
                        }
                    ) {
                        Text(stringResource(R.string.updates_btn_update_usque))
                    }
                }
            }

            // TUN Bridge
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(
                        modifier = Modifier.weight(1f).padding(end = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(stringResource(R.string.updates_tun_title), fontWeight = FontWeight.SemiBold)
                        Text(
                            text = when {
                                summary.tunnelLatest.isBlank() -> stringResource(R.string.updates_tun_desc_fmt, summary.tunnelCurrent)
                                summary.tunnelUpdateAvailable && summary.appUpdateAvailable ->
                                    stringResource(R.string.updates_tun_avail_app_fmt, summary.tunnelCurrent, summary.tunnelLatest)
                                summary.tunnelUpdateAvailable ->
                                    stringResource(R.string.updates_tun_avail_next_fmt, summary.tunnelCurrent, summary.tunnelLatest)
                                else -> stringResource(R.string.updates_uptodate_fmt, summary.tunnelCurrent)
                            },
                            fontSize = 12.sp,
                            color = if (summary.tunnelUpdateAvailable) ModBoxColors.Green else ModBoxColors.TextMuted
                        )
                    }
                    if (summary.tunnelUpdateAvailable && summary.appUpdateAvailable && summary.appDownloadUrl.isNotBlank()) {
                        OutlinedButton(
                            enabled = !busy,
                            onClick = {
                                busy = true
                                busyLabel = downloadingLabel
                                scope.launch {
                                    val result = UpdaterManager.downloadAndInstallApk(
                                        context.applicationContext,
                                        summary.appDownloadUrl,
                                        summary.appSha256
                                    )
                                    busy = false
                                    onToast(result.getOrElse { it.message ?: "Update failed" })
                                }
                            }
                        ) {
                            Text(stringResource(R.string.updates_btn_update_app))
                        }
                    } else {
                        LtrText(
                            text = "v${summary.tunnelCurrent}",
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            // Cached .srs Rule-Sets
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                        Text(stringResource(R.string.updates_rulesets_title), fontWeight = FontWeight.SemiBold)
                        Text(
                            text = stringResource(
                                R.string.updates_rulesets_fmt,
                                summary.rulesetsCount,
                                summary.rulesetFiles.joinToString(", ").ifBlank { stringResource(R.string.updates_rulesets_none) }
                            ),
                            fontSize = 12.sp,
                            color = ModBoxColors.TextMuted
                        )
                    }
                    Button(
                        enabled = !busy,
                        onClick = {
                            busy = true
                            busyLabel = refreshingLabel
                            scope.launch {
                                val result = UpdaterManager.refreshRuleSets()
                                busy = false
                                onToast("${result.checked} / ${result.updated}")
                                if (result.updated > 0 && isConnected) onReconnect()
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                    ) {
                        Text(stringResource(R.string.updates_btn_refresh_srs), fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            // Auto-Update Preferences
            SectionCard {
                Text(stringResource(R.string.updates_prefs_title), fontWeight = FontWeight.SemiBold)
                ToggleRow(stringResource(R.string.updates_pref_auto_check), settings.autoCheck) { v ->
                    AppRepository.updateUpdaterSettings { it.copy(autoCheck = v) }
                }
                ToggleRow(stringResource(R.string.updates_pref_auto_rulesets), settings.autoUpdateRulesets) { v ->
                    AppRepository.updateUpdaterSettings { it.copy(autoUpdateRulesets = v) }
                }
                ToggleRow(stringResource(R.string.updates_pref_prerelease), settings.includePrerelease) { v ->
                    AppRepository.updateUpdaterSettings { it.copy(includePrerelease = v) }
                }
                LtrBox {
                    OutlinedTextField(
                        value = appUpdateUrlInput,
                        onValueChange = { appUpdateUrlInput = it },
                        label = { Text(stringResource(R.string.updates_manifest_url_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Button(onClick = {
                    AppRepository.updateUpdaterSettings { it.copy(appUpdateUrl = appUpdateUrlInput.trim()) }
                    onToast(res.getString(R.string.toast_updates_url_saved))
                }) {
                    Text(stringResource(R.string.updates_btn_save_url))
                }
            }
        }
    }
}

@Composable
fun SettingsScreen(
    currentLanguageTag: String,
    onSelectLanguage: (String) -> Unit,
    onOpenAi: () -> Unit,
    onOpenUpdates: () -> Unit,
    onOpenLogs: () -> Unit,
    onReconnect: () -> Unit,
    onToast: (String) -> Unit
) {
    val context = LocalContext.current
    val res = context.resources
    val accent = MaterialTheme.colorScheme.primary

    val engine by AppRepository.engineSettings.collectAsStateWithLifecycle()
    val wifiBypass by AppRepository.wifiBypass.collectAsStateWithLifecycle()
    val isConnected by remember {
        AppRepository.vpnState
            .map { it.phase == ConnectionPhase.CONNECTED || it.phase == ConnectionPhase.CONNECTING }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.phase.let {
            it == ConnectionPhase.CONNECTED || it == ConnectionPhase.CONNECTING
        }
    )

    var remoteDns by remember(engine.remoteDns) { mutableStateOf(engine.remoteDns) }
    var directDns by remember(engine.directDns) { mutableStateOf(engine.directDns) }
    var mtuText by remember(engine.tunMtu) { mutableStateOf(engine.tunMtu.toString()) }
    var capDownText by remember(engine.globalDownRate) { mutableStateOf(engine.globalDownRate.toString()) }
    var capUpText by remember(engine.globalUpRate) { mutableStateOf(engine.globalUpRate.toString()) }
    var capUnit by remember(engine.globalSpeedUnit) { mutableStateOf(engine.globalSpeedUnit) }
    var wifiSsidInput by remember { mutableStateOf("") }
    var hasLocationPerm by remember { mutableStateOf(WifiSsidMonitor.hasLocationPermission(context)) }
    var currentSsid by remember { mutableStateOf(if (hasLocationPerm) WifiSsidMonitor.getCurrentSsid(context) else null) }

    val locationPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasLocationPerm = granted || WifiSsidMonitor.hasLocationPermission(context)
        currentSsid = if (hasLocationPerm) WifiSsidMonitor.getCurrentSsid(context) else null
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val json = AppRepository.exportBackupJson(BuildConfig.VERSION_NAME)
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
            } ?: throw IllegalStateException("Cannot open output stream")
            onToast(res.getString(R.string.toast_backup_exported))
        }.onFailure { err ->
            onToast(res.getString(R.string.toast_backup_failed_fmt, err.message ?: "Write failed"))
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val text = context.contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                ?: throw IllegalStateException("Cannot open input stream")
            val result = AppRepository.importBackupJson(text)
            result.fold(
                onSuccess = { restored ->
                    onToast(res.getString(R.string.toast_backup_imported_fmt, restored.profilesStore.profiles.size))
                },
                onFailure = { err ->
                    onToast(res.getString(R.string.toast_backup_failed_fmt, err.message ?: "Invalid backup"))
                }
            )
        }.onFailure { err ->
            onToast(res.getString(R.string.toast_backup_failed_fmt, err.message ?: "Read failed"))
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = stringResource(R.string.settings_title),
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                color = ModBoxColors.TextPrimary
            )
            if (isConnected) {
                Button(
                    onClick = onReconnect,
                    colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                ) {
                    Text(stringResource(R.string.action_apply_reconnect), fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 1. Language & Appearance
        SectionCard {
            Text(stringResource(R.string.settings_section_language_theme), fontWeight = FontWeight.SemiBold)

            Text(stringResource(R.string.settings_language_label), fontSize = 12.5.sp, color = ModBoxColors.TextMuted)
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    "auto" to stringResource(R.string.settings_lang_auto),
                    "en" to stringResource(R.string.settings_lang_en),
                    "ar" to stringResource(R.string.settings_lang_ar)
                ).forEach { (tag, label) ->
                    FilterChip(
                        selected = currentLanguageTag == tag,
                        onClick = { onSelectLanguage(tag) },
                        label = { Text(label) }
                    )
                }
            }

            Text(stringResource(R.string.settings_theme_label), fontSize = 12.5.sp, color = ModBoxColors.TextMuted)
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    "obsidian-gold" to stringResource(R.string.theme_gold),
                    "emerald-velvet" to stringResource(R.string.theme_emerald),
                    "midnight-sapphire" to stringResource(R.string.theme_sapphire),
                    "crimson-ruby" to stringResource(R.string.theme_ruby)
                ).forEach { (id, label) ->
                    FilterChip(
                        selected = engine.theme == id,
                        onClick = { AppRepository.updateEngineSettings { it.copy(theme = id) } },
                        label = { Text(label) }
                    )
                }
            }
        }

        // 2. Tools & Diagnostics (AI Assistant, Updates, Logs)
        SectionCard {
            Text(stringResource(R.string.settings_section_tools), fontWeight = FontWeight.SemiBold)
            ToolNavRow(
                icon = Icons.Rounded.AutoAwesome,
                title = stringResource(R.string.settings_tool_ai_title),
                subtitle = stringResource(R.string.settings_tool_ai_desc),
                onClick = onOpenAi
            )
            HorizontalDivider(color = ModBoxColors.Border)
            ToolNavRow(
                icon = Icons.Rounded.SystemUpdateAlt,
                title = stringResource(R.string.settings_tool_updates_title),
                subtitle = stringResource(R.string.settings_tool_updates_desc),
                onClick = onOpenUpdates
            )
            HorizontalDivider(color = ModBoxColors.Border)
            ToolNavRow(
                icon = Icons.Rounded.Terminal,
                title = stringResource(R.string.settings_tool_logs_title),
                subtitle = stringResource(R.string.settings_tool_logs_desc),
                onClick = onOpenLogs
            )
        }

        // 3. Protection & Routing
        SectionCard {
            Text(stringResource(R.string.settings_section_protection), fontWeight = FontWeight.SemiBold)
            ToggleRow(stringResource(R.string.settings_kill_switch), engine.killSwitch) { v ->
                AppRepository.updateEngineSettings { it.copy(killSwitch = v) }
            }
            OutlinedButton(
                onClick = {
                    runCatching {
                        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    }.onFailure { onToast(res.getString(R.string.toast_open_vpn_settings)) }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.settings_system_vpn_btn))
            }
            ToggleRow(stringResource(R.string.settings_block_quic), engine.blockQuicUdp443) { v ->
                AppRepository.updateEngineSettings { it.copy(blockQuicUdp443 = v) }
            }
            ToggleRow(stringResource(R.string.settings_block_ipv6), engine.blockIpv6) { v ->
                AppRepository.updateEngineSettings { it.copy(blockIpv6 = v) }
            }
            ToggleRow(stringResource(R.string.settings_clean_leak_guard), engine.cleanLeakGuard) { v ->
                AppRepository.updateEngineSettings { it.copy(cleanLeakGuard = v) }
            }
            ToggleRow(stringResource(R.string.settings_bypass_lan), engine.bypassLan) { v ->
                AppRepository.updateEngineSettings { it.copy(bypassLan = v) }
            }
            ToggleRow(stringResource(R.string.settings_allow_insecure), engine.allowInsecureTls) { v ->
                AppRepository.updateEngineSettings { it.copy(allowInsecureTls = v) }
            }
            ToggleRow(stringResource(R.string.settings_sniffer_enable), engine.protocolSniffer) { v ->
                AppRepository.updateEngineSettings { it.copy(protocolSniffer = v) }
            }
            if (engine.protocolSniffer) {
                ToggleRow(stringResource(R.string.settings_sniffer_override), engine.sniffOverrideDestination) { v ->
                    AppRepository.updateEngineSettings { it.copy(sniffOverrideDestination = v) }
                }
            }

            Text(stringResource(R.string.settings_utls_label), fontSize = 12.5.sp, color = ModBoxColors.TextMuted)
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    "" to stringResource(R.string.settings_utls_default),
                    "edge" to stringResource(R.string.settings_utls_edge),
                    "firefox" to "firefox",
                    "safari" to "safari",
                    "ios" to "ios",
                    "chrome" to "chrome",
                    "randomized" to "randomized",
                    "random" to "random"
                ).forEach { (fp, lbl) ->
                    FilterChip(
                        selected = engine.utlsFingerprintOverride == fp,
                        onClick = { AppRepository.updateEngineSettings { it.copy(utlsFingerprintOverride = fp) } },
                        label = { Text(lbl) }
                    )
                }
            }

            Text(stringResource(R.string.settings_gaming_label), fontSize = 12.5.sp, color = ModBoxColors.TextMuted)
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    "off" to stringResource(R.string.settings_gaming_off),
                    "1hop" to stringResource(R.string.settings_gaming_1hop),
                    "direct" to stringResource(R.string.settings_gaming_direct)
                ).forEach { (modeKey, modeLabel) ->
                    FilterChip(
                        selected = engine.gamingUdpFastpath == modeKey,
                        onClick = { AppRepository.updateEngineSettings { it.copy(gamingUdpFastpath = modeKey) } },
                        label = { Text(modeLabel) }
                    )
                }
            }

            Text(stringResource(R.string.settings_dns_strategy), fontSize = 12.5.sp, color = ModBoxColors.TextMuted)
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("ipv4_only", "prefer_ipv4", "auto").forEach { s ->
                    FilterChip(
                        selected = engine.dnsStrategy == s,
                        onClick = { AppRepository.updateEngineSettings { it.copy(dnsStrategy = s) } },
                        label = { LtrText(s) }
                    )
                }
            }

            LtrBox {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = remoteDns,
                        onValueChange = { remoteDns = it },
                        label = { Text(stringResource(R.string.settings_remote_dns)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = directDns,
                        onValueChange = { directDns = it },
                        label = { Text(stringResource(R.string.settings_direct_dns)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = mtuText,
                        onValueChange = { mtuText = it.filter { c -> c.isDigit() } },
                        label = { Text(stringResource(R.string.settings_tun_mtu)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = {
                    val mtu = (mtuText.toIntOrNull() ?: 1400).coerceIn(1280, 1500)
                    AppRepository.updateEngineSettings {
                        it.copy(remoteDns = remoteDns.trim(), directDns = directDns.trim(), tunMtu = mtu)
                    }
                    onToast(res.getString(R.string.toast_engine_saved))
                }) {
                    Text(stringResource(R.string.settings_save_engine))
                }
                OutlinedButton(onClick = {
                    AppRepository.resetEngineDefaults()
                    onToast(res.getString(R.string.toast_engine_reset))
                }) {
                    Text(stringResource(R.string.settings_reset_defaults))
                }
            }
        }

        // 4. Bandwidth Limiter & LAN Proxy Sharing
        SectionCard {
            Text(stringResource(R.string.settings_section_bandwidth), fontWeight = FontWeight.SemiBold)
            ToggleRow(stringResource(R.string.settings_lan_proxy_fmt, engine.lanProxyPort), engine.lanProxyEnabled) { v ->
                AppRepository.updateEngineSettings { it.copy(lanProxyEnabled = v) }
            }
            HorizontalDivider(color = ModBoxColors.Border)
            Text(stringResource(R.string.settings_speed_cap_title), fontWeight = FontWeight.Medium, fontSize = 14.sp)
            Text(
                text = stringResource(R.string.settings_speed_cap_desc),
                fontSize = 12.sp,
                color = ModBoxColors.TextMuted
            )
            ToggleRow(stringResource(R.string.settings_speed_cap_enable), engine.globalSpeedCapEnabled) { v ->
                AppRepository.updateEngineSettings { it.copy(globalSpeedCapEnabled = v) }
                if (isConnected) {
                    onToast(res.getString(R.string.toast_speed_cap_saved_reconnect))
                }
            }
            LtrBox {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = capDownText,
                        onValueChange = { capDownText = it.filter { c -> c.isDigit() || c == '.' } },
                        label = { Text(stringResource(R.string.settings_speed_down_cap)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = capUpText,
                        onValueChange = { capUpText = it.filter { c -> c.isDigit() || c == '.' } },
                        label = { Text(stringResource(R.string.settings_speed_up_cap)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("Mbps", "MB/s").forEach { u ->
                    FilterChip(selected = capUnit == u, onClick = { capUnit = u }, label = { LtrText(u) })
                }
            }
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("5", "10", "20", "25", "28", "50").forEach { preset ->
                    AssistChip(
                        onClick = {
                            capDownText = preset
                            capUpText = preset
                            capUnit = "Mbps"
                        },
                        label = { LtrText("$preset Mbps") }
                    )
                }
            }
            Button(onClick = {
                val down = (capDownText.toDoubleOrNull() ?: 25.0).coerceAtLeast(0.1)
                val up = (capUpText.toDoubleOrNull() ?: down).coerceAtLeast(0.1)
                AppRepository.updateEngineSettings {
                    it.copy(
                        globalSpeedCapEnabled = true,
                        globalDownRate = down,
                        globalUpRate = up,
                        globalSpeedUnit = capUnit
                    )
                }
                if (isConnected && ModBoxVpnService.isGlobalCapLive()) {
                    ModBoxVpnService.updateLiveGlobalCap(down, up, capUnit)
                    onToast(res.getString(R.string.toast_speed_cap_updated_live))
                } else if (isConnected) {
                    onToast(res.getString(R.string.toast_speed_cap_saved_reconnect))
                } else {
                    onToast(res.getString(R.string.toast_speed_cap_saved_fmt, down.toString(), up.toString(), capUnit))
                }
            }) {
                Text(stringResource(R.string.settings_speed_save))
            }
        }

        // 5. On-Demand Wi-Fi Auto-Bypass
        SectionCard {
            Text(stringResource(R.string.settings_section_wifi), fontWeight = FontWeight.SemiBold)
            ToggleRow(stringResource(R.string.settings_wifi_enable), wifiBypass.enabled) { v ->
                AppRepository.updateWifiBypass { it.copy(enabled = v) }
            }
            ToggleRow(stringResource(R.string.settings_wifi_auto_reconnect), wifiBypass.autoReconnect) { v ->
                AppRepository.updateWifiBypass { it.copy(autoReconnect = v) }
            }
            if (!hasLocationPerm) {
                Text(
                    text = stringResource(R.string.settings_wifi_perm_hint),
                    fontSize = 11.5.sp,
                    color = ModBoxColors.Amber
                )
                OutlinedButton(
                    onClick = { locationPermLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.settings_wifi_grant_perm))
                }
            } else if (!currentSsid.isNullOrBlank()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.settings_wifi_current_fmt, currentSsid!!),
                        fontSize = 12.sp,
                        color = ModBoxColors.TextMuted,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = {
                        val ssid = currentSsid ?: return@TextButton
                        AppRepository.updateWifiBypass { cur -> cur.copy(bypassSsids = (cur.bypassSsids + ssid).distinct()) }
                    }) {
                        Text(stringResource(R.string.settings_wifi_add_current))
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = wifiSsidInput,
                    onValueChange = { wifiSsidInput = it },
                    label = { Text(stringResource(R.string.settings_wifi_ssid_label)) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(onClick = {
                    val clean = wifiSsidInput.trim()
                    if (clean.isNotEmpty()) {
                        AppRepository.updateWifiBypass { cur -> cur.copy(bypassSsids = (cur.bypassSsids + clean).distinct()) }
                        wifiSsidInput = ""
                    }
                }) {
                    Text(stringResource(R.string.settings_wifi_add_btn))
                }
            }
            if (wifiBypass.bypassSsids.isEmpty()) {
                Text(stringResource(R.string.settings_wifi_empty), fontSize = 12.sp, color = ModBoxColors.TextMuted)
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    wifiBypass.bypassSsids.forEach { ssid ->
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = ModBoxColors.BgElevated,
                            border = BorderStroke(1.dp, ModBoxColors.Border),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(ssid, color = ModBoxColors.TextPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                                IconButton(onClick = {
                                    AppRepository.updateWifiBypass { cur -> cur.copy(bypassSsids = cur.bypassSsids - ssid) }
                                }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = ModBoxColors.Red, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }
            }
        }

        // 6. Full Backup & Restore
        SectionCard {
            Text(stringResource(R.string.settings_section_backup), fontWeight = FontWeight.SemiBold)
            Text(
                text = stringResource(R.string.settings_backup_desc),
                fontSize = 12.sp,
                color = ModBoxColors.TextMuted
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Button(
                    onClick = { exportBackupLauncher.launch("modbox-vpn-backup-${BuildConfig.VERSION_NAME}.json") },
                    colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(stringResource(R.string.settings_backup_export), fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                OutlinedButton(
                    onClick = { importBackupLauncher.launch(arrayOf("application/json", "*/*")) },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(stringResource(R.string.settings_backup_import), maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            contentAlignment = Alignment.Center
        ) {
            LtrText(
                text = stringResource(R.string.settings_about_version_fmt, BuildConfig.VERSION_NAME),
                color = ModBoxColors.TextMuted,
                fontSize = 12.sp
            )
        }
    }
}

@Composable
private fun ToolNavRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = accent.copy(alpha = 0.14f)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.padding(8.dp).size(20.dp)
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = ModBoxColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                color = ModBoxColors.TextMuted,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(
            imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
            contentDescription = null,
            tint = ModBoxColors.TextMuted
        )
    }
}
