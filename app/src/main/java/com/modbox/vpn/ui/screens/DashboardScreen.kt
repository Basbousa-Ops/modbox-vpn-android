package com.modbox.vpn.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.modbox.vpn.BuildConfig
import com.modbox.vpn.R
import com.modbox.vpn.core.IpQualityChecker
import com.modbox.vpn.core.PresetsRepository
import com.modbox.vpn.core.UpdaterManager
import com.modbox.vpn.core.UriParser
import com.modbox.vpn.model.IpQualityReport
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.SubscriptionItem
import com.modbox.vpn.model.TrafficSample
import com.modbox.vpn.ui.components.*
import com.modbox.vpn.ui.theme.ModBoxColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

private data class SpeedSnapshot(
    val downBps: Long,
    val upBps: Long,
    val totalDown: Long,
    val totalUp: Long
)

@Composable
fun DashboardScreen(
    onToggleVpn: () -> Unit,
    onOpenServers: () -> Unit,
    onOpenSplit: () -> Unit = {},
    onOpenSettings: () -> Unit = {},
    dismissedUpdateVersion: String? = null,
    onDismissUpdateBanner: (String) -> Unit = {},
    onToast: (String) -> Unit = {}
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var showImportDialog by remember { mutableStateOf(false) }
    var isDownloadingUpdate by remember { mutableStateOf(false) }

    val updateSummary by AppRepository.updateSummary.collectAsStateWithLifecycle()
    val showUpdateBanner = remember(updateSummary, dismissedUpdateVersion) {
        val latest = updateSummary.appLatest.trim()
        val isGenuinelyNewer = latest.isNotEmpty() && (
            UpdaterManager.isNewer(latest, BuildConfig.VERSION_NAME) ||
                updateSummary.appLatestVersionCode > BuildConfig.VERSION_CODE
            )
        updateSummary.appUpdateAvailable &&
            isGenuinelyNewer &&
            updateSummary.appDownloadUrl.isNotBlank() &&
            dismissedUpdateVersion != latest
    }

    val parseFailedMsg = stringResource(R.string.toast_import_parse_failed)
    val subEmptyMsg = stringResource(R.string.toast_sub_empty)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        DashboardHeader()

        if (showUpdateBanner) {
            UpdateAvailableBannerCard(
                version = updateSummary.appLatest.trim().removePrefix("v").removePrefix("V"),
                isDownloading = isDownloadingUpdate,
                onUpdateNow = {
                    if (isDownloadingUpdate) return@UpdateAvailableBannerCard
                    isDownloadingUpdate = true
                    scope.launch {
                        val res = UpdaterManager.downloadAndInstallApk(
                            context = context,
                            downloadUrl = updateSummary.appDownloadUrl,
                            expectedSha256 = updateSummary.appSha256
                        )
                        isDownloadingUpdate = false
                        res.fold(
                            onSuccess = { msg -> onToast(msg) },
                            onFailure = { err -> onToast(err.message ?: "Update failed") }
                        )
                    }
                },
                onDismiss = { onDismissUpdateBanner(updateSummary.appLatest.trim()) }
            )
        }

        HeroConnectCard(
            onToggleVpn = onToggleVpn,
            onOpenServers = onOpenServers,
            onOpenImport = { showImportDialog = true }
        )

        ThroughputStrip()

        IpQualityCard(onToast = onToast)

        QuickControlsGrid(
            onOpenSplit = onOpenSplit,
            onOpenSettings = onOpenSettings,
            onToast = onToast
        )

        TrafficSparklineCard()

        ConnectionOverviewCard()
    }

    if (showImportDialog) {
        val defaultSubName = stringResource(R.string.import_tab_sub)
        val res = context.resources
        ImportConfigDialog(
            onDismiss = { showImportDialog = false },
            onImportText = { raw ->
                val parsed = UriParser.parseText(raw)
                if (parsed.isEmpty()) {
                    onToast(parseFailedMsg)
                } else {
                    val count = AppRepository.addProfiles(parsed)
                    onToast(res.getString(R.string.toast_imported_servers_fmt, count))
                    showImportDialog = false
                }
            },
            onImportSubscription = { name, url ->
                scope.launch {
                    try {
                        val sub = SubscriptionItem(name = name.ifBlank { defaultSubName }, url = url.trim())
                        val list = withContext(Dispatchers.IO) { UriParser.fetchSubscription(sub.url, sub.id) }
                        if (list.isEmpty()) {
                            onToast(subEmptyMsg)
                        } else {
                            AppRepository.saveSubscription(sub.copy(updatedAt = System.currentTimeMillis(), profileCount = list.size))
                            AppRepository.addProfiles(list, replaceSubId = sub.id)
                            onToast(res.getString(R.string.toast_sub_added_fmt, list.size))
                            showImportDialog = false
                        }
                    } catch (e: Exception) {
                        onToast(res.getString(R.string.toast_sub_failed_fmt, e.message ?: ""))
                    }
                }
            },
            onToast = onToast
        )
    }
}

@Composable
private fun UpdateAvailableBannerCard(
    version: String,
    isDownloading: Boolean,
    onUpdateNow: () -> Unit,
    onDismiss: () -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.elevatedCardColors(
            containerColor = ModBoxColors.Card
        ),
        elevation = CardDefaults.elevatedCardElevation(defaultElevation = 2.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(accent.copy(alpha = 0.08f))
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = accent.copy(alpha = 0.16f),
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
                ) {
                    Icon(
                        imageVector = Icons.Rounded.SystemUpdate,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.padding(8.dp).size(20.dp)
                    )
                }
                Text(
                    text = stringResource(R.string.update_banner_title_fmt, version),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = ModBoxColors.TextPrimary,
                    modifier = Modifier.weight(1f),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onDismiss,
                    enabled = !isDownloading
                ) {
                    Text(
                        text = stringResource(R.string.update_banner_later),
                        color = ModBoxColors.TextMuted,
                        fontWeight = FontWeight.Medium
                    )
                }
                Button(
                    onClick = onUpdateNow,
                    enabled = !isDownloading,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    if (isDownloading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = stringResource(R.string.updates_downloading),
                            fontWeight = FontWeight.SemiBold
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.update_banner_update_now),
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DashboardHeader() {
    val accent = MaterialTheme.colorScheme.primary
    val phaseState by remember {
        AppRepository.vpnState
            .map { it.phase to it.connectedSince }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.let { it.phase to it.connectedSince }
    )
    val (phase, connectedSince) = phaseState

    var uptimeText by remember { mutableStateOf("00:00:00") }
    LaunchedEffect(phase, connectedSince) {
        while (phase == ConnectionPhase.CONNECTED && connectedSince > 0L) {
            val sec = ((System.currentTimeMillis() - connectedSince) / 1000L).coerceAtLeast(0L)
            uptimeText = String.format(Locale.US, "%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
            delay(1000)
        }
        if (phase != ConnectionPhase.CONNECTED) uptimeText = "00:00:00"
    }

    val statusColor by animateColorAsState(
        targetValue = when (phase) {
            ConnectionPhase.CONNECTED -> ModBoxColors.Green
            ConnectionPhase.CONNECTING -> accent
            ConnectionPhase.ERROR -> ModBoxColors.Red
            ConnectionPhase.DISCONNECTED -> ModBoxColors.TextMuted
        },
        label = "headerStatusColor"
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = accent.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
            ) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.padding(7.dp).size(20.dp)
                )
            }
            Text(
                text = stringResource(R.string.app_name),
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
                color = ModBoxColors.TextPrimary
            )
        }

        Surface(
            shape = RoundedCornerShape(10.dp),
            color = when (phase) {
                ConnectionPhase.CONNECTED -> ModBoxColors.Green.copy(alpha = 0.15f)
                ConnectionPhase.CONNECTING -> accent.copy(alpha = 0.15f)
                ConnectionPhase.ERROR -> ModBoxColors.Red.copy(alpha = 0.15f)
                ConnectionPhase.DISCONNECTED -> ModBoxColors.Card
            },
            border = BorderStroke(1.dp, statusColor.copy(alpha = 0.45f))
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(statusColor)
                )
                Text(
                    text = when (phase) {
                        ConnectionPhase.CONNECTED -> stringResource(R.string.status_protected)
                        ConnectionPhase.CONNECTING -> stringResource(R.string.status_connecting)
                        ConnectionPhase.ERROR -> stringResource(R.string.status_error)
                        ConnectionPhase.DISCONNECTED -> stringResource(R.string.status_disconnected)
                    },
                    color = statusColor,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold
                )
                if (phase == ConnectionPhase.CONNECTED) {
                    LtrText(
                        text = uptimeText,
                        color = ModBoxColors.Green,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

@Composable
private fun HeroConnectCard(
    onToggleVpn: () -> Unit,
    onOpenServers: () -> Unit,
    onOpenImport: () -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    val phaseAndError by remember {
        AppRepository.vpnState
            .map { it.phase to it.errorMessage }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.let { it.phase to it.errorMessage }
    )
    val (phase, errorMessage) = phaseAndError

    val isConnected = phase == ConnectionPhase.CONNECTED
    val isConnecting = phase == ConnectionPhase.CONNECTING
    val isError = phase == ConnectionPhase.ERROR

    val orbColor by animateColorAsState(
        targetValue = when {
            isConnected -> ModBoxColors.Green
            isConnecting -> accent
            isError -> ModBoxColors.Red
            else -> accent.copy(alpha = 0.9f)
        },
        label = "orbColor"
    )

    val pulseScale = if (isConnecting) {
        val infiniteTransition = rememberInfiniteTransition(label = "pulse")
        val anim by infiniteTransition.animateFloat(
            initialValue = 0.96f,
            targetValue = 1.05f,
            animationSpec = infiniteRepeatable(
                animation = tween(900, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "pulseScale"
        )
        anim
    } else 1f

    val profilesStore by AppRepository.profilesStore.collectAsStateWithLifecycle()
    val selectedProfile = remember(profilesStore) {
        profilesStore.profiles.firstOrNull { it.id == profilesStore.selectedId }
            ?: profilesStore.profiles.firstOrNull()
    }

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = ModBoxColors.Card,
        border = BorderStroke(1.dp, ModBoxColors.Border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 24.dp, horizontal = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(168.dp)
                    .scale(pulseScale)
                    .clip(CircleShape)
                    .background(
                        Brush.radialGradient(
                            colors = listOf(orbColor.copy(alpha = 0.30f), Color.Transparent)
                        )
                    )
                    .clickable(onClick = onToggleVpn)
            ) {
                Surface(
                    shape = CircleShape,
                    color = ModBoxColors.BgElevated,
                    border = BorderStroke(3.dp, orbColor),
                    modifier = Modifier.size(128.dp)
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center
                    ) {
                        if (isConnecting) {
                            CircularProgressIndicator(
                                color = orbColor,
                                strokeWidth = 3.dp,
                                modifier = Modifier.size(38.dp)
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.PowerSettingsNew,
                                contentDescription = stringResource(R.string.cd_toggle_vpn),
                                tint = orbColor,
                                modifier = Modifier.size(44.dp)
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = when {
                                isConnected -> stringResource(R.string.btn_disconnect)
                                isConnecting -> stringResource(R.string.btn_starting)
                                else -> stringResource(R.string.btn_connect)
                            },
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.8.sp,
                            color = orbColor
                        )
                    }
                }
            }

            if (!errorMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = ModBoxColors.Red.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, ModBoxColors.Red.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = ModBoxColors.Red, modifier = Modifier.size(18.dp))
                        Text(
                            text = errorMessage,
                            color = ModBoxColors.Red,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            if (selectedProfile == null) {
                // Friendly Empty State Onboarding
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = ModBoxColors.BgElevated,
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CloudDownload,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(32.dp)
                        )
                        Text(
                            text = stringResource(R.string.home_no_server_title),
                            color = ModBoxColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 15.sp,
                            textAlign = TextAlign.Center
                        )
                        Text(
                            text = stringResource(R.string.home_no_server_desc),
                            color = ModBoxColors.TextMuted,
                            fontSize = 12.5.sp,
                            textAlign = TextAlign.Center
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = onOpenImport,
                                colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Rounded.AddLink, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = stringResource(R.string.home_import_config_link),
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            OutlinedButton(onClick = onOpenServers) {
                                Text(stringResource(R.string.home_browse_servers), maxLines = 1)
                            }
                        }
                    }
                }
            } else {
                // Active Server Summary Card + One-Tap Import
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = ModBoxColors.BgElevated,
                    border = BorderStroke(1.dp, ModBoxColors.Border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenServers)
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = accent.copy(alpha = 0.14f)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Dns,
                                    contentDescription = stringResource(R.string.cd_active_server),
                                    tint = accent,
                                    modifier = Modifier.padding(8.dp).size(20.dp)
                                )
                            }
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = selectedProfile.name,
                                    color = ModBoxColors.TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 14.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Surface(
                                        shape = RoundedCornerShape(5.dp),
                                        color = accent.copy(alpha = 0.16f)
                                    ) {
                                        LtrText(
                                            text = selectedProfile.protocol.uppercase(Locale.US),
                                            color = accent,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold,
                                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                        )
                                    }
                                    LtrText(
                                        text = "${selectedProfile.server}:${selectedProfile.port}",
                                        color = ModBoxColors.TextMuted,
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            selectedProfile.latencyMs?.let { ms ->
                                val pingColor = when {
                                    ms < 180 -> ModBoxColors.Green
                                    ms < 400 -> accent
                                    else -> ModBoxColors.Red
                                }
                                LtrText(
                                    text = stringResource(R.string.servers_ping_ms_fmt, ms),
                                    color = pingColor,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                                contentDescription = stringResource(R.string.home_tap_to_switch),
                                tint = ModBoxColors.TextMuted
                            )
                        }
                    }
                }

                OutlinedButton(
                    onClick = onOpenImport,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.4f))
                ) {
                    Icon(Icons.Rounded.AddLink, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.home_import_config_link),
                        color = accent,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    }
}

@Composable
private fun ThroughputStrip() {
    val stats by remember {
        AppRepository.vpnState
            .map { SpeedSnapshot(it.downSpeedBps, it.upSpeedBps, it.totalDownBytes, it.totalUpBytes) }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.let {
            SpeedSnapshot(it.downSpeedBps, it.upSpeedBps, it.totalDownBytes, it.totalUpBytes)
        }
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        MetricCard(
            title = stringResource(R.string.home_download),
            value = formatRate(stats.downBps),
            subtitle = stringResource(R.string.home_total_fmt, formatBytes(stats.totalDown)),
            color = ModBoxColors.Green,
            icon = Icons.Rounded.ArrowDownward,
            modifier = Modifier.weight(1f)
        )
        MetricCard(
            title = stringResource(R.string.home_upload),
            value = formatRate(stats.upBps),
            subtitle = stringResource(R.string.home_total_fmt, formatBytes(stats.totalUp)),
            color = ModBoxColors.Blue,
            icon = Icons.Rounded.ArrowUpward,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
private fun TrafficSparklineCard() {
    val history by AppRepository.trafficHistory.collectAsStateWithLifecycle()

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = ModBoxColors.Card,
        border = BorderStroke(1.dp, ModBoxColors.Border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = stringResource(R.string.home_live_throughput),
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp,
                    color = ModBoxColors.TextPrimary
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    LegendDot(label = stringResource(R.string.home_legend_down), color = ModBoxColors.Green)
                    LegendDot(label = stringResource(R.string.home_legend_up), color = ModBoxColors.Blue)
                }
            }
            Spacer(Modifier.height(10.dp))
            LtrBox {
                TrafficSparkline(
                    history = history,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(84.dp)
                )
            }
        }
    }
}

@Composable
private fun LegendDot(label: String, color: Color) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(text = label, color = color, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun ConnectionOverviewCard() {
    val engine by AppRepository.engineSettings.collectAsStateWithLifecycle()
    val splitConfig by AppRepository.splitTunnel.collectAsStateWithLifecycle()

    val enabledWebRules = remember(splitConfig.websites) { splitConfig.websites.count { it.enabled } }
    val splitModeLabel = when (splitConfig.mode) {
        "bypass" -> stringResource(R.string.split_mode_bypass)
        "proxy_only" -> stringResource(R.string.split_mode_proxy_only)
        else -> stringResource(R.string.split_mode_global)
    }

    SectionCard {
        Text(
            text = stringResource(R.string.home_connection_overview),
            fontWeight = FontWeight.SemiBold,
            fontSize = 14.sp,
            color = ModBoxColors.TextPrimary
        )

        OverviewRow(
            label = stringResource(R.string.home_overview_quic),
            value = if (engine.blockQuicUdp443) stringResource(R.string.state_enabled_buffered) else stringResource(R.string.state_allowed),
            isLtrValue = false
        )
        OverviewRow(
            label = stringResource(R.string.home_overview_ipv6),
            value = if (engine.blockIpv6) stringResource(R.string.state_blocked_no_leak) else stringResource(R.string.state_allowed),
            isLtrValue = false
        )
        OverviewRow(
            label = stringResource(R.string.home_overview_dns),
            value = "${engine.dnsStrategy} / ${engine.remoteDns}",
            isLtrValue = true
        )
        OverviewRow(
            label = stringResource(R.string.home_overview_mtu),
            value = engine.tunMtu.toString(),
            isLtrValue = true
        )
        OverviewRow(
            label = stringResource(R.string.home_overview_speed_cap),
            value = if (engine.globalSpeedCapEnabled) {
                String.format(Locale.US, "%.1f/%.1f %s", engine.globalDownRate, engine.globalUpRate, engine.globalSpeedUnit)
            } else {
                stringResource(R.string.state_off)
            },
            isLtrValue = engine.globalSpeedCapEnabled
        )
        OverviewRow(
            label = stringResource(R.string.home_overview_split),
            value = stringResource(
                R.string.home_split_summary_fmt,
                splitModeLabel,
                enabledWebRules,
                splitConfig.appPackages.size
            ),
            isLtrValue = false
        )
    }
}

@Composable
private fun OverviewRow(
    label: String,
    value: String,
    isLtrValue: Boolean
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = ModBoxColors.TextMuted,
            fontSize = 12.5.sp,
            modifier = Modifier.padding(end = 12.dp)
        )
        if (isLtrValue) {
            LtrText(
                text = value,
                color = ModBoxColors.TextPrimary,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = 210.dp)
            )
        } else {
            Text(
                text = value,
                color = ModBoxColors.TextPrimary,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun MetricCard(
    title: String,
    value: String,
    subtitle: String,
    color: Color,
    icon: ImageVector,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = ModBoxColors.Card,
        border = BorderStroke(1.dp, ModBoxColors.Border),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
                Text(title, color = ModBoxColors.TextMuted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            }
            LtrText(
                text = value,
                color = ModBoxColors.TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = subtitle,
                color = ModBoxColors.TextMuted,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun TrafficSparkline(history: List<TrafficSample>, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        for (i in 1..3) {
            val y = h * i / 4f
            drawLine(Color(0x14FFFFFF), Offset(0f, y), Offset(w, y), strokeWidth = 1f)
        }
        if (history.size < 2) return@Canvas
        val maxVal = history.maxOf { maxOf(it.downBps, it.upBps) }.coerceAtLeast(16_384L).toFloat()
        val stepX = w / (history.size - 1).toFloat()

        fun drawSeries(selector: (TrafficSample) -> Long, color: Color) {
            val path = Path()
            history.forEachIndexed { idx, sample ->
                val x = idx * stepX
                val y = h - (selector(sample).toFloat() / maxVal).coerceIn(0f, 1f) * (h - 8f) - 4f
                if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            drawPath(path, color = color, style = Stroke(width = 3f, cap = StrokeCap.Round))
        }
        drawSeries({ it.downBps }, ModBoxColors.Green)
        drawSeries({ it.upBps }, ModBoxColors.Blue)
    }
}

@Composable
private fun IpQualityCard(onToast: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    val accent = MaterialTheme.colorScheme.primary
    val report by AppRepository.lastIpQuality.collectAsStateWithLifecycle()
    val engine by AppRepository.engineSettings.collectAsStateWithLifecycle()
    val isConnected by remember {
        AppRepository.vpnState.map { it.phase == ConnectionPhase.CONNECTED }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED)
    var checking by remember { mutableStateOf(false) }
    val failedMsg = stringResource(R.string.ipq_failed)

    SectionCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.weight(1f)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = accent.copy(alpha = 0.14f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.padding(8.dp).size(19.dp)
                    )
                }
                Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = stringResource(R.string.ipq_title),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp,
                        color = ModBoxColors.TextPrimary
                    )
                    Text(
                        text = stringResource(R.string.ipq_subtitle),
                        fontSize = 11.5.sp,
                        color = ModBoxColors.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Button(
                enabled = !checking,
                onClick = {
                    checking = true
                    scope.launch {
                        val res = IpQualityChecker.check(useLocalProxy = isConnected, mixedPort = engine.mixedPort)
                        AppRepository.setLastIpQuality(res)
                        checking = false
                        if (!res.ok) onToast(res.error ?: failedMsg)
                    }
                },
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
            ) {
                if (checking) {
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = ModBoxColors.Bg)
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.ipq_checking), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                } else {
                    Text(stringResource(R.string.ipq_btn_check), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        report?.takeIf { it.ok }?.let { r ->
            IpQualityReportBody(r)
        }
    }
}

@Composable
private fun IpQualityReportBody(report: IpQualityReport) {
    val riskColor = when (report.risk_level) {
        "low" -> ModBoxColors.Green
        "medium" -> ModBoxColors.Amber
        else -> ModBoxColors.Red
    }
    val riskLabel = when (report.risk_level) {
        "low" -> stringResource(R.string.ipq_risk_low)
        "medium" -> stringResource(R.string.ipq_risk_medium)
        else -> stringResource(R.string.ipq_risk_high)
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ModBoxColors.BgElevated,
        border = BorderStroke(1.dp, ModBoxColors.Border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    LtrText(
                        text = report.ip,
                        color = ModBoxColors.TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp
                    )
                    LtrText(
                        text = listOfNotNull(
                            report.country.takeIf { it.isNotBlank() },
                            report.asn.takeIf { it.isNotBlank() },
                            report.ip_type.uppercase(Locale.US)
                        ).joinToString(" • "),
                        color = ModBoxColors.TextMuted,
                        fontSize = 11.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = riskColor.copy(alpha = 0.16f),
                    border = BorderStroke(1.dp, riskColor.copy(alpha = 0.45f))
                ) {
                    Text(
                        text = "$riskLabel • ${stringResource(R.string.ipq_score_fmt, report.risk_score)}",
                        color = riskColor,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ServiceProbeBadge(stringResource(R.string.ipq_google), report.checks.google_captcha, Modifier.weight(1f))
                ServiceProbeBadge(stringResource(R.string.ipq_chatgpt), report.checks.chatgpt, Modifier.weight(1f))
                ServiceProbeBadge(stringResource(R.string.ipq_netflix), report.checks.netflix, Modifier.weight(1f))
                ServiceProbeBadge(stringResource(R.string.ipq_youtube), report.checks.youtube, Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun ServiceProbeBadge(label: String, status: String, modifier: Modifier = Modifier) {
    val col = when (status.lowercase()) {
        "clean", "accessible", "full" -> ModBoxColors.Green
        "originals", "captcha" -> ModBoxColors.Amber
        "blocked" -> ModBoxColors.Red
        else -> ModBoxColors.TextMuted
    }
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = col.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, col.copy(alpha = 0.35f)),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 5.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(text = label, color = ModBoxColors.TextPrimary, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
            LtrText(text = status.uppercase(Locale.US), color = col, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, maxLines = 1)
        }
    }
}

@Composable
private fun QuickControlsGrid(
    onOpenSplit: () -> Unit,
    onOpenSettings: () -> Unit,
    onToast: (String) -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    val engine by AppRepository.engineSettings.collectAsStateWithLifecycle()
    val wifiBypass by AppRepository.wifiBypass.collectAsStateWithLifecycle()
    val presetsPayload by AppRepository.presetsPayload.collectAsStateWithLifecycle()
    val splitConfig by AppRepository.splitTunnel.collectAsStateWithLifecycle()

    val activePresetsCount = remember(presetsPayload, splitConfig) {
        presetsPayload.presets.count { PresetsRepository.isPresetActive(it, splitConfig) }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
            text = stringResource(R.string.home_quick_actions),
            fontSize = 13.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = ModBoxColors.TextMuted,
            modifier = Modifier.padding(horizontal = 2.dp)
        )
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            QuickControlTile(
                title = stringResource(R.string.quick_presets_title),
                subtitle = stringResource(R.string.quick_presets_sub_fmt, activePresetsCount),
                icon = Icons.Rounded.Widgets,
                active = activePresetsCount > 0,
                accentColor = accent,
                onClick = onOpenSplit,
                modifier = Modifier.weight(1f)
            )
            QuickControlTile(
                title = stringResource(R.string.quick_wifi_title),
                subtitle = if (wifiBypass.enabled) stringResource(R.string.quick_wifi_on_fmt, wifiBypass.bypassSsids.size) else stringResource(R.string.quick_wifi_off),
                icon = Icons.Rounded.Wifi,
                active = wifiBypass.enabled,
                accentColor = ModBoxColors.Blue,
                onClick = onOpenSettings,
                modifier = Modifier.weight(1f)
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            QuickControlTile(
                title = stringResource(R.string.quick_sniffer_title),
                subtitle = if (engine.protocolSniffer) stringResource(R.string.quick_sniffer_on) else stringResource(R.string.quick_sniffer_off),
                icon = Icons.Rounded.Radar,
                active = engine.protocolSniffer,
                accentColor = ModBoxColors.Green,
                onClick = {
                    val next = !engine.protocolSniffer
                    AppRepository.updateEngineSettings { it.copy(protocolSniffer = next) }
                    onToast(if (next) "Protocol Sniffer: ON" else "Protocol Sniffer: OFF")
                },
                modifier = Modifier.weight(1f)
            )
            QuickControlTile(
                title = stringResource(R.string.quick_backup_title),
                subtitle = stringResource(R.string.quick_backup_sub),
                icon = Icons.Rounded.Backup,
                active = false,
                accentColor = accent,
                onClick = onOpenSettings,
                modifier = Modifier.weight(1f)
            )
        }
    }
}
