package com.modbox.vpn.ui.screens

import android.graphics.Bitmap
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.modbox.vpn.R
import com.modbox.vpn.core.PresetsRepository
import com.modbox.vpn.core.WarpGenerator
import kotlinx.coroutines.launch
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.InstalledAppInfo
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.WebsiteRule
import com.modbox.vpn.ui.components.LtrBox
import com.modbox.vpn.ui.components.LtrText
import com.modbox.vpn.ui.theme.ModBoxColors
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.util.Locale

private fun formatSplitProfileLabel(
    profile: ServerProfile,
    profilesById: Map<String, ServerProfile>,
    viaActiveLabel: String,
    viaMissingLabel: String,
    includeProtocol: Boolean = true
): String {
    val isWarp = AppRepository.isWarpProfile(profile)
    val detourId = AppRepository.extractDetourProfileId(profile)
    val chainTag = when {
        detourId.isEmpty() -> ""
        detourId == WarpGenerator.ACTIVE_DETOUR_ID -> " ($viaActiveLabel)"
        else -> {
            val hopName = profilesById[detourId]?.name ?: viaMissingLabel
            " ($hopName)"
        }
    }
    val protoSuffix = if (includeProtocol && !isWarp) " • ${profile.protocol.uppercase(Locale.US)}" else ""
    return "${profile.name}$chainTag$protoSuffix"
}

@Composable
fun SplitTunnelScreen(
    onReconnect: () -> Unit,
    onToast: (String) -> Unit
) {
    val context = LocalContext.current
    val res = context.resources
    val accent = MaterialTheme.colorScheme.primary

    val scope = rememberCoroutineScope()
    val config by AppRepository.splitTunnel.collectAsStateWithLifecycle()
    val presetsPayload by AppRepository.presetsPayload.collectAsStateWithLifecycle()
    var refreshingPresets by remember { mutableStateOf(false) }
    val profilesStore by AppRepository.profilesStore.collectAsStateWithLifecycle()
    val profiles = profilesStore.profiles
    val isConnected by remember {
        AppRepository.vpnState
            .map { it.phase == ConnectionPhase.CONNECTED || it.phase == ConnectionPhase.CONNECTING }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.phase.let {
            it == ConnectionPhase.CONNECTED || it == ConnectionPhase.CONNECTING
        }
    )

    var subTab by remember { mutableIntStateOf(0) }
    var ruleInput by remember { mutableStateOf("") }
    var ruleAction by remember { mutableStateOf("direct") }
    var selectedTargetProfileId by remember {
        mutableStateOf(profiles.firstOrNull()?.id)
    }
    var editingRule by remember { mutableStateOf<WebsiteRule?>(null) }

    var appQuery by remember { mutableStateOf("") }
    var debouncedAppQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }
    var installedApps by remember { mutableStateOf<List<InstalledAppInfo>>(emptyList()) }
    var loadingApps by remember { mutableStateOf(false) }

    val profilesById = remember(profiles) { profiles.associateBy { it.id } }
    val viaActiveLabel = stringResource(R.string.servers_via_active)
    val viaMissingLabel = stringResource(R.string.servers_via_missing)

    LaunchedEffect(profiles) {
        if (selectedTargetProfileId == null || profiles.none { it.id == selectedTargetProfileId }) {
            selectedTargetProfileId = profiles.firstOrNull()?.id
        }
    }

    LaunchedEffect(appQuery) {
        delay(160)
        debouncedAppQuery = appQuery
    }

    LaunchedEffect(subTab) {
        if (subTab == 1 && installedApps.isEmpty()) {
            loadingApps = true
            installedApps = AppRepository.loadInstalledApps(context)
            loadingApps = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = stringResource(R.string.split_title),
                    fontSize = 24.sp,
                    fontWeight = FontWeight.Bold,
                    color = ModBoxColors.TextPrimary
                )
                Text(
                    text = stringResource(R.string.split_subtitle),
                    fontSize = 12.sp,
                    color = ModBoxColors.TextMuted
                )
            }
            if (isConnected) {
                Button(
                    onClick = onReconnect,
                    colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.action_apply_reconnect), fontWeight = FontWeight.SemiBold)
                }
            }
        }

        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf(
                "global" to stringResource(R.string.split_mode_global),
                "bypass" to stringResource(R.string.split_mode_bypass),
                "proxy_only" to stringResource(R.string.split_mode_proxy_only)
            ).forEach { (id, label) ->
                FilterChip(
                    selected = config.mode == id,
                    onClick = { AppRepository.updateSplitTunnel { it.copy(mode = id) } },
                    label = { Text(label) }
                )
            }
        }

        TabRow(selectedTabIndex = subTab, containerColor = ModBoxColors.BgElevated) {
            Tab(
                selected = subTab == 0,
                onClick = { subTab = 0 },
                text = { Text(stringResource(R.string.split_tab_websites_fmt, config.websites.size), maxLines = 1, overflow = TextOverflow.Ellipsis) }
            )
            Tab(
                selected = subTab == 1,
                onClick = { subTab = 1 },
                text = { Text(stringResource(R.string.split_tab_apps_fmt, config.appPackages.size), maxLines = 1, overflow = TextOverflow.Ellipsis) }
            )
            Tab(
                selected = subTab == 2,
                onClick = { subTab = 2 },
                text = { Text(stringResource(R.string.split_tab_presets_fmt, presetsPayload.presets.size), maxLines = 1, overflow = TextOverflow.Ellipsis) }
            )
        }

        if (subTab == 0) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = stringResource(R.string.split_add_rule),
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = ModBoxColors.TextPrimary
                    )

                    LtrBox {
                        OutlinedTextField(
                            value = ruleInput,
                            onValueChange = { ruleInput = it },
                            label = { Text(stringResource(R.string.split_rule_label)) },
                            placeholder = { Text(stringResource(R.string.split_rule_placeholder)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(
                                "direct" to stringResource(R.string.split_action_direct),
                                "proxy" to stringResource(R.string.split_action_proxy),
                                "block" to stringResource(R.string.split_action_block),
                                "profile" to stringResource(R.string.split_action_config)
                            ).forEach { (act, lbl) ->
                                FilterChip(
                                    selected = ruleAction == act,
                                    onClick = { ruleAction = act },
                                    label = { Text(lbl) }
                                )
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                val v = ruleInput.trim()
                                if (v.isEmpty()) {
                                    onToast(res.getString(R.string.toast_enter_rule))
                                    return@Button
                                }
                                val targetProfile = if (ruleAction == "profile") {
                                    selectedTargetProfileId?.let { profilesById[it] }
                                } else null
                                if (ruleAction == "profile" && targetProfile == null) {
                                    onToast(res.getString(R.string.toast_select_target_config))
                                    return@Button
                                }
                                val low = v.lowercase(Locale.US)
                                val matchType = when {
                                    low.startsWith("geosite:") || low.startsWith("geoip:") -> "rule_set"
                                    v.contains('/') || v.all { it.isDigit() || it == '.' } -> "ip_cidr"
                                    else -> "domain_suffix"
                                }
                                val newRule = WebsiteRule(
                                    value = v,
                                    matchType = matchType,
                                    action = ruleAction,
                                    targetProfileId = targetProfile?.id
                                )
                                AppRepository.updateSplitTunnel { cur ->
                                    cur.copy(websites = cur.websites + newRule)
                                }
                                ruleInput = ""
                                val destText = if (targetProfile != null) "-> ${targetProfile.name}" else "-> ${ruleAction.uppercase(Locale.US)}"
                                onToast("$v $destText")
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                        ) {
                            Text(stringResource(R.string.split_btn_add_rule), fontWeight = FontWeight.SemiBold)
                        }
                    }

                    if (ruleAction == "profile") {
                        ProfileDropdownSelector(
                            profiles = profiles,
                            profilesById = profilesById,
                            selectedProfileId = selectedTargetProfileId,
                            onSelectProfileId = { selectedTargetProfileId = it },
                            label = stringResource(R.string.split_target_config)
                        )
                    }
                }
            }

            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                items(config.websites, key = { it.id }) { rule ->
                    val targetProfile = rule.targetProfileId?.let { profilesById[it] }
                    val isProfileAction = rule.action.equals("profile", ignoreCase = true)

                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = ModBoxColors.Card,
                        border = BorderStroke(1.dp, ModBoxColors.Border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { editingRule = rule }
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                LtrText(
                                    text = rule.value,
                                    fontWeight = FontWeight.Medium,
                                    color = ModBoxColors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    LtrText(
                                        text = rule.matchType,
                                        fontSize = 11.5.sp,
                                        color = ModBoxColors.TextMuted
                                    )
                                    if (isProfileAction) {
                                        if (targetProfile != null) {
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = accent.copy(alpha = 0.16f),
                                                border = BorderStroke(1.dp, accent.copy(alpha = 0.45f))
                                            ) {
                                                Row(
                                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                                                ) {
                                                    Icon(
                                                        Icons.AutoMirrored.Rounded.ArrowForward,
                                                        contentDescription = null,
                                                        tint = accent,
                                                        modifier = Modifier.size(12.dp)
                                                    )
                                                    Text(
                                                        text = formatSplitProfileLabel(
                                                            targetProfile,
                                                            profilesById,
                                                            viaActiveLabel,
                                                            viaMissingLabel,
                                                            includeProtocol = true
                                                        ),
                                                        color = accent,
                                                        fontSize = 11.sp,
                                                        fontWeight = FontWeight.SemiBold,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }
                                        } else {
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = ModBoxColors.Red.copy(alpha = 0.16f),
                                                border = BorderStroke(1.dp, ModBoxColors.Red.copy(alpha = 0.45f))
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.split_missing_config),
                                                    color = ModBoxColors.Red,
                                                    fontSize = 11.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                                                )
                                            }
                                        }
                                    } else {
                                        val badgeColor = when (rule.action.lowercase()) {
                                            "direct" -> ModBoxColors.Green
                                            "proxy" -> ModBoxColors.Blue
                                            "block" -> ModBoxColors.Red
                                            else -> ModBoxColors.TextMuted
                                        }
                                        val actionText = when (rule.action.lowercase()) {
                                            "direct" -> stringResource(R.string.split_action_direct)
                                            "proxy" -> stringResource(R.string.split_action_proxy)
                                            "block" -> stringResource(R.string.split_action_block)
                                            else -> rule.action.uppercase(Locale.US)
                                        }
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = badgeColor.copy(alpha = 0.14f)
                                        ) {
                                            Text(
                                                text = actionText,
                                                color = badgeColor,
                                                fontSize = 10.5.sp,
                                                fontWeight = FontWeight.Bold,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                            )
                                        }
                                    }
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(onClick = { editingRule = rule }) {
                                    Icon(
                                        Icons.Rounded.Edit,
                                        contentDescription = stringResource(R.string.action_edit),
                                        tint = ModBoxColors.TextMuted,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                                Switch(
                                    checked = rule.enabled,
                                    onCheckedChange = { checked ->
                                        AppRepository.updateSplitTunnel { cur ->
                                            cur.copy(websites = cur.websites.map { if (it.id == rule.id) it.copy(enabled = checked) else it })
                                        }
                                    }
                                )
                                IconButton(onClick = {
                                    AppRepository.updateSplitTunnel { cur ->
                                        cur.copy(websites = cur.websites.filterNot { it.id == rule.id })
                                    }
                                }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = stringResource(R.string.action_delete), tint = ModBoxColors.Red)
                                }
                            }
                        }
                    }
                }
            }
        } else if (subTab == 1) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(Icons.Rounded.Info, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                    Text(
                        text = stringResource(R.string.split_apps_info),
                        fontSize = 11.5.sp,
                        color = ModBoxColors.TextMuted
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = appQuery,
                    onValueChange = { appQuery = it },
                    label = { Text(stringResource(R.string.split_search_apps)) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                FilterChip(
                    selected = showSystemApps,
                    onClick = { showSystemApps = !showSystemApps },
                    label = { Text(stringResource(R.string.split_system_apps)) }
                )
            }
            Text(
                text = when (config.mode) {
                    "proxy_only" -> stringResource(R.string.split_mode_hint_proxy_only)
                    "bypass" -> stringResource(R.string.split_mode_hint_bypass)
                    else -> stringResource(R.string.split_mode_hint_global)
                },
                fontSize = 12.sp,
                color = ModBoxColors.TextMuted
            )
            if (loadingApps) {
                Box(Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = accent)
                }
            } else {
                val selectedSet = remember(config.appPackages) { config.appPackages.toHashSet() }
                val filtered = remember(installedApps, debouncedAppQuery, showSystemApps, selectedSet) {
                    val q = debouncedAppQuery.trim().lowercase(Locale.getDefault())
                    installedApps
                        .filter { showSystemApps || !it.isSystem || it.packageName in selectedSet }
                        .filter { q.isEmpty() || it.label.lowercase(Locale.getDefault()).contains(q) || it.packageName.lowercase(Locale.US).contains(q) }
                        .sortedWith(compareByDescending<InstalledAppInfo> { it.packageName in selectedSet }.thenBy { it.label.lowercase(Locale.getDefault()) })
                }
                LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = app.packageName in selectedSet
                        AppSplitRow(
                            app = app,
                            checked = checked,
                            onCheckedChange = { isChecked ->
                                AppRepository.updateSplitTunnel { cur ->
                                    val next = if (isChecked) (cur.appPackages + app.packageName).distinct()
                                    else cur.appPackages - app.packageName
                                    cur.copy(appPackages = next)
                                }
                            }
                        )
                    }
                }
            }
        } else {
            val isArabic = Locale.getDefault().language.startsWith("ar", ignoreCase = true)
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(stringResource(R.string.presets_header_title), fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = ModBoxColors.TextPrimary)
                        Text(stringResource(R.string.presets_header_desc), fontSize = 11.5.sp, color = ModBoxColors.TextMuted)
                    }
                    OutlinedButton(
                        enabled = !refreshingPresets,
                        onClick = {
                            refreshingPresets = true
                            scope.launch {
                                val r = AppRepository.refreshPresets()
                                refreshingPresets = false
                                r.fold(
                                    onSuccess = { p -> onToast(res.getString(R.string.presets_refreshed_fmt, p.presets.size)) },
                                    onFailure = { onToast(res.getString(R.string.presets_refresh_failed)) }
                                )
                            }
                        }
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.presets_refresh))
                    }
                }
            }

            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                items(presetsPayload.presets, key = { it.id }) { preset ->
                    val active = PresetsRepository.isPresetActive(preset, config)
                    val displayName = if (isArabic && preset.name_ar.isNotBlank()) preset.name_ar else preset.name
                    val ruleCount = preset.domains.size + preset.ip_cidrs.size
                    val actionColor = when (preset.default_action.lowercase()) {
                        "direct" -> ModBoxColors.Green
                        "block" -> ModBoxColors.Red
                        else -> ModBoxColors.Blue
                    }
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (active) accent.copy(alpha = 0.09f) else ModBoxColors.Card,
                        border = BorderStroke(1.dp, if (active) accent.copy(alpha = 0.45f) else ModBoxColors.Border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { AppRepository.toggleServicePreset(preset, !active) }
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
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
                                    color = ModBoxColors.BgElevated
                                ) {
                                    Text(
                                        text = preset.icon.ifBlank { "🌐" },
                                        fontSize = 20.sp,
                                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp)
                                    )
                                }
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        text = displayName,
                                        color = ModBoxColors.TextPrimary,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 14.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = stringResource(R.string.presets_rules_count_fmt, ruleCount, preset.default_action.uppercase(Locale.US)),
                                            color = actionColor,
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.Medium
                                        )
                                    }
                                }
                            }
                            Switch(
                                checked = active,
                                onCheckedChange = { AppRepository.toggleServicePreset(preset, it) }
                            )
                        }
                    }
                }
            }
        }
    }

    editingRule?.let { targetRule ->
        EditWebsiteRuleDialog(
            rule = targetRule,
            profiles = profiles,
            onDismiss = { editingRule = null },
            onSave = { updated ->
                AppRepository.updateSplitTunnel { cur ->
                    cur.copy(websites = cur.websites.map { if (it.id == updated.id) updated else it })
                }
                editingRule = null
                val dest = if (updated.action == "profile") {
                    profilesById[updated.targetProfileId]?.name ?: ""
                } else {
                    updated.action.uppercase(Locale.US)
                }
                onToast("${updated.value} -> $dest")
            },
            onToast = onToast
        )
    }
}

@Composable
private fun AppSplitRow(
    app: InstalledAppInfo,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val context = LocalContext.current
    val accent = MaterialTheme.colorScheme.primary
    val iconBitmap by produceState<Bitmap?>(
        initialValue = AppRepository.getCachedAppIcon(app.packageName),
        key1 = app.packageName
    ) {
        if (value == null) {
            value = AppRepository.loadAppIcon(context, app.packageName)
        }
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (checked) accent.copy(alpha = 0.1f) else ModBoxColors.Card,
        border = BorderStroke(1.dp, if (checked) accent.copy(alpha = 0.5f) else ModBoxColors.Border),
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Checkbox(checked = checked, onCheckedChange = onCheckedChange)
            val bmp = iconBitmap
            if (bmp != null) {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = null,
                    modifier = Modifier
                        .size(34.dp)
                        .clip(RoundedCornerShape(8.dp))
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(ModBoxColors.BgElevated),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.Rounded.Apps, contentDescription = null, tint = ModBoxColors.TextMuted, modifier = Modifier.size(18.dp))
                }
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.label,
                    color = ModBoxColors.TextPrimary,
                    fontWeight = FontWeight.Medium,
                    fontSize = 13.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                LtrText(
                    text = app.packageName,
                    color = ModBoxColors.TextMuted,
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun ProfileDropdownSelector(
    profiles: List<ServerProfile>,
    profilesById: Map<String, ServerProfile>,
    selectedProfileId: String?,
    onSelectProfileId: (String) -> Unit,
    label: String
) {
    val accent = MaterialTheme.colorScheme.primary
    var expanded by remember { mutableStateOf(false) }
    val selectedProfile = profiles.firstOrNull { it.id == selectedProfileId }
    val viaActiveLabel = stringResource(R.string.servers_via_active)
    val viaMissingLabel = stringResource(R.string.servers_via_missing)

    if (profiles.isEmpty()) {
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = ModBoxColors.Red.copy(alpha = 0.12f),
            border = BorderStroke(1.dp, ModBoxColors.Red.copy(alpha = 0.4f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                text = stringResource(R.string.split_no_configs),
                color = ModBoxColors.Red,
                fontSize = 12.sp,
                modifier = Modifier.padding(12.dp)
            )
        }
        return
    }

    Box(modifier = Modifier.fillMaxWidth()) {
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = ModBoxColors.BgElevated,
            border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
            modifier = Modifier
                .fillMaxWidth()
                .clickable { expanded = true }
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(label, fontSize = 11.sp, color = ModBoxColors.TextMuted)
                    Text(
                        text = if (selectedProfile != null) {
                            formatSplitProfileLabel(selectedProfile, profilesById, viaActiveLabel, viaMissingLabel, includeProtocol = true)
                        } else {
                            stringResource(R.string.split_select_config)
                        },
                        color = ModBoxColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Icon(
                    if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = accent
                )
            }
        }

        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            containerColor = ModBoxColors.BgElevated
        ) {
            profiles.forEach { profile ->
                val isSelected = profile.id == selectedProfileId
                DropdownMenuItem(
                    text = {
                        Column {
                            Text(
                                text = formatSplitProfileLabel(profile, profilesById, viaActiveLabel, viaMissingLabel, includeProtocol = true),
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                color = if (isSelected) accent else ModBoxColors.TextPrimary,
                                fontSize = 13.5.sp
                            )
                            LtrText(
                                text = "${profile.server}:${profile.port}",
                                fontSize = 11.5.sp,
                                color = ModBoxColors.TextMuted
                            )
                        }
                    },
                    onClick = {
                        onSelectProfileId(profile.id)
                        expanded = false
                    }
                )
            }
        }
    }
}

@Composable
private fun EditWebsiteRuleDialog(
    rule: WebsiteRule,
    profiles: List<ServerProfile>,
    onDismiss: () -> Unit,
    onSave: (WebsiteRule) -> Unit,
    onToast: (String) -> Unit
) {
    val res = LocalContext.current.resources
    val profilesById = remember(profiles) { profiles.associateBy { it.id } }
    var valueText by remember(rule) { mutableStateOf(rule.value) }
    var matchType by remember(rule) { mutableStateOf(rule.matchType) }
    var action by remember(rule) { mutableStateOf(rule.action.lowercase()) }
    var targetProfileId by remember(rule, profiles) {
        mutableStateOf(
            rule.targetProfileId?.takeIf { id -> profiles.any { it.id == id } }
                ?: profiles.firstOrNull()?.id
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = ModBoxColors.BgElevated,
        title = { Text(stringResource(R.string.split_edit_rule_title), fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                LtrBox {
                    OutlinedTextField(
                        value = valueText,
                        onValueChange = { valueText = it },
                        label = { Text(stringResource(R.string.split_rule_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Text(stringResource(R.string.split_match_type), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        "domain_suffix" to stringResource(R.string.split_match_suffix),
                        "domain" to stringResource(R.string.split_match_exact),
                        "domain_keyword" to stringResource(R.string.split_match_keyword),
                        "ip_cidr" to stringResource(R.string.split_match_cidr),
                        "rule_set" to stringResource(R.string.split_match_ruleset)
                    ).forEach { (id, lbl) ->
                        FilterChip(
                            selected = matchType == id,
                            onClick = { matchType = id },
                            label = { Text(lbl) }
                        )
                    }
                }
                Text(stringResource(R.string.split_action_label), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        "direct" to stringResource(R.string.split_action_direct),
                        "proxy" to stringResource(R.string.split_action_proxy),
                        "block" to stringResource(R.string.split_action_block),
                        "profile" to stringResource(R.string.split_action_config)
                    ).forEach { (act, lbl) ->
                        FilterChip(
                            selected = action == act,
                            onClick = { action = act },
                            label = { Text(lbl) }
                        )
                    }
                }
                if (action == "profile") {
                    ProfileDropdownSelector(
                        profiles = profiles,
                        profilesById = profilesById,
                        selectedProfileId = targetProfileId,
                        onSelectProfileId = { targetProfileId = it },
                        label = stringResource(R.string.split_route_through)
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                val cleanVal = valueText.trim()
                if (cleanVal.isEmpty()) {
                    onToast(res.getString(R.string.toast_rule_empty))
                    return@Button
                }
                if (action == "profile" && (targetProfileId.isNullOrBlank() || profiles.none { it.id == targetProfileId })) {
                    onToast(res.getString(R.string.toast_rule_invalid_config))
                    return@Button
                }
                onSave(
                    rule.copy(
                        value = cleanVal,
                        matchType = matchType,
                        action = action,
                        targetProfileId = if (action == "profile") targetProfileId else null
                    )
                )
            }) {
                Text(stringResource(R.string.split_save_rule))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) }
        }
    )
}
