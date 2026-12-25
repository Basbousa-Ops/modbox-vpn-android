package com.modbox.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.modbox.vpn.R
import com.modbox.vpn.core.UriParser
import com.modbox.vpn.core.WarpGenerator
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.SubscriptionItem
import com.modbox.vpn.ui.components.ImportConfigDialog
import com.modbox.vpn.ui.components.LtrBox
import com.modbox.vpn.ui.components.LtrText
import com.modbox.vpn.ui.theme.ModBoxColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

@Composable
fun ServersScreen(
    onSelectProfile: (ServerProfile) -> Unit,
    onReconnect: () -> Unit,
    onToast: (String) -> Unit
) {
    val context = LocalContext.current
    val res = context.resources
    val scope = rememberCoroutineScope()
    val accent = MaterialTheme.colorScheme.primary

    val store by AppRepository.profilesStore.collectAsStateWithLifecycle()
    val isConnected by remember {
        AppRepository.vpnState
            .map { it.phase == ConnectionPhase.CONNECTED || it.phase == ConnectionPhase.CONNECTING }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.phase.let {
            it == ConnectionPhase.CONNECTED || it == ConnectionPhase.CONNECTING
        }
    )

    var showImportDialog by remember { mutableStateOf(false) }
    var showWgConfDialog by remember { mutableStateOf(false) }
    var editorTarget by remember { mutableStateOf<ServerProfile?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var isPinging by remember { mutableStateOf(false) }
    var isRefreshingSubs by remember { mutableStateOf(false) }

    val profilesById = remember(store.profiles) { store.profiles.associateBy { it.id } }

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
                    text = stringResource(R.string.servers_title),
                    fontSize = 24.sp,
                    fontWeight = FontWeight.Bold,
                    color = ModBoxColors.TextPrimary
                )
                Text(
                    text = stringResource(R.string.servers_count_fmt, store.profiles.size, store.subscriptions.size),
                    fontSize = 12.sp,
                    color = ModBoxColors.TextMuted
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                        if (clip.isEmpty()) {
                            onToast(res.getString(R.string.toast_clipboard_empty))
                        } else {
                            val parsed = UriParser.parseText(clip)
                            if (parsed.isEmpty()) {
                                onToast(res.getString(R.string.toast_clipboard_invalid))
                            } else {
                                val n = AppRepository.addProfiles(parsed)
                                onToast(res.getString(R.string.toast_imported_clipboard_fmt, n))
                            }
                        }
                    }
                ) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.servers_paste))
                }
                Button(
                    onClick = { showImportDialog = true },
                    colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.servers_import), fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // Action bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = { showWgConfDialog = true },
                border = BorderStroke(1.dp, ModBoxColors.Blue.copy(alpha = 0.65f))
            ) {
                Text(stringResource(R.string.servers_import_wg), color = ModBoxColors.Blue, fontWeight = FontWeight.SemiBold)
            }
            FilledTonalButton(
                onClick = {
                    editorTarget = null
                    showEditor = true
                }
            ) {
                Icon(Icons.Rounded.EditNote, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(5.dp))
                Text(stringResource(R.string.servers_new_manual))
            }
            FilledTonalButton(
                enabled = !isPinging && store.profiles.isNotEmpty(),
                onClick = {
                    isPinging = true
                    scope.launch {
                        val results = withContext(Dispatchers.IO) {
                            store.profiles.map { p ->
                                async {
                                    val (h, pt) = UriParser.pingTarget(p)
                                    p.id to UriParser.tcpPing(h, pt)
                                }
                            }.awaitAll().toMap()
                        }
                        AppRepository.updateProfileLatencies(results)
                        isPinging = false
                        onToast(res.getString(R.string.toast_pinged_fmt, results.size))
                    }
                }
            ) {
                Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(if (isPinging) R.string.servers_pinging else R.string.servers_ping_all))
            }
            if (store.subscriptions.isNotEmpty()) {
                FilledTonalButton(
                    enabled = !isRefreshingSubs,
                    onClick = {
                        isRefreshingSubs = true
                        scope.launch {
                            var total = 0
                            withContext(Dispatchers.IO) {
                                for (sub in store.subscriptions) {
                                    try {
                                        val list = UriParser.fetchSubscription(sub.url, sub.id)
                                        AppRepository.addProfiles(list, replaceSubId = sub.id)
                                        AppRepository.saveSubscription(
                                            sub.copy(updatedAt = System.currentTimeMillis(), profileCount = list.size)
                                        )
                                        total += list.size
                                    } catch (e: Exception) {
                                        AppRepository.addLog("ERROR", "Sub refresh failed (${sub.name}): ${e.message}")
                                    }
                                }
                            }
                            isRefreshingSubs = false
                            onToast(res.getString(R.string.toast_subs_refreshed_fmt, total))
                        }
                    }
                ) {
                    Icon(Icons.Rounded.Sync, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(if (isRefreshingSubs) R.string.servers_updating else R.string.servers_update_subs))
                }
            }
        }

        if (store.profiles.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, ModBoxColors.Border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = accent, modifier = Modifier.size(40.dp))
                    Text(
                        text = stringResource(R.string.servers_empty_title),
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 16.sp,
                        color = ModBoxColors.TextPrimary
                    )
                    Text(
                        text = stringResource(R.string.servers_empty_desc),
                        color = ModBoxColors.TextMuted,
                        fontSize = 13.sp
                    )
                }
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.weight(1f)
            ) {
                items(store.profiles, key = { it.id }) { profile ->
                    val selected = profile.id == store.selectedId
                    val isWarp = remember(profile.outboundJson, profile.name, profile.protocol) {
                        AppRepository.isWarpProfile(profile)
                    }
                    val detourId = remember(profile.outboundJson) {
                        AppRepository.extractDetourProfileId(profile)
                    }
                    val viaActiveText = stringResource(R.string.servers_via_active)
                    val viaMissingText = stringResource(R.string.servers_via_missing)
                    val chainBadge = remember(detourId, profilesById, viaActiveText, viaMissingText) {
                        when {
                            detourId.isEmpty() -> null
                            detourId == WarpGenerator.ACTIVE_DETOUR_ID -> viaActiveText to ModBoxColors.Blue
                            else -> {
                                val hop = profilesById[detourId]
                                if (hop != null) (res.getString(R.string.servers_via_fmt, hop.name) to ModBoxColors.Blue)
                                else (viaMissingText to ModBoxColors.Red)
                            }
                        }
                    }
                    val warpBadgeColor = Color(0xFFF97316)

                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (selected) accent.copy(alpha = 0.12f) else ModBoxColors.Card,
                        border = BorderStroke(1.dp, if (selected) accent else ModBoxColors.Border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelectProfile(profile) }
                    ) {
                        Row(
                            modifier = Modifier.padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Surface(
                                        shape = RoundedCornerShape(6.dp),
                                        color = accent.copy(alpha = 0.18f)
                                    ) {
                                        LtrText(
                                            text = profile.protocol.uppercase(Locale.US),
                                            color = accent,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                    if (isWarp) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = warpBadgeColor.copy(alpha = 0.18f),
                                            border = BorderStroke(1.dp, warpBadgeColor.copy(alpha = 0.5f))
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(2.dp)
                                            ) {
                                                Icon(
                                                    Icons.Rounded.Bolt,
                                                    contentDescription = null,
                                                    tint = warpBadgeColor,
                                                    modifier = Modifier.size(11.dp)
                                                )
                                                LtrText(
                                                    text = stringResource(R.string.servers_badge_warp),
                                                    color = warpBadgeColor,
                                                    fontSize = 10.sp,
                                                    fontWeight = FontWeight.Bold
                                                )
                                            }
                                        }
                                    }
                                    Text(
                                        text = profile.name,
                                        color = ModBoxColors.TextPrimary,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 14.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    chainBadge?.let { (label, color) ->
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = color.copy(alpha = 0.16f),
                                            border = BorderStroke(1.dp, color.copy(alpha = 0.45f))
                                        ) {
                                            Row(
                                                modifier = Modifier
                                                    .widthIn(max = 150.dp)
                                                    .padding(horizontal = 6.dp, vertical = 1.5.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(3.dp)
                                            ) {
                                                Icon(
                                                    Icons.Rounded.Link,
                                                    contentDescription = null,
                                                    tint = color,
                                                    modifier = Modifier.size(11.dp)
                                                )
                                                Text(
                                                    text = label,
                                                    color = color,
                                                    fontSize = 10.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }
                                    }
                                    LtrText(
                                        text = "${profile.server}:${profile.port}",
                                        color = ModBoxColors.TextMuted,
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                                profile.latencyMs?.let { ms ->
                                    val pingColor = when {
                                        ms < 180 -> ModBoxColors.Green
                                        ms < 400 -> accent
                                        else -> ModBoxColors.Red
                                    }
                                    LtrText(
                                        text = stringResource(R.string.servers_ping_ms_fmt, ms),
                                        color = pingColor,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                                val canExportUri = remember(profile.protocol, profile.rawUri) {
                                    profile.protocol.equals("ssh", ignoreCase = true) || profile.rawUri.isNotBlank()
                                }
                                if (canExportUri) {
                                    IconButton(onClick = {
                                        val exported = UriParser.exportProfileUri(profile)
                                        if (exported.isNotBlank()) {
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                            cm.setPrimaryClip(ClipData.newPlainText("ModBox URI", exported))
                                            onToast(res.getString(R.string.toast_copied_uri))
                                        }
                                    }) {
                                        Icon(
                                            Icons.Rounded.ContentCopy,
                                            contentDescription = stringResource(R.string.action_copy),
                                            tint = ModBoxColors.TextMuted,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                }
                                IconButton(onClick = {
                                    editorTarget = profile
                                    showEditor = true
                                }) {
                                    Icon(
                                        Icons.Rounded.Edit,
                                        contentDescription = stringResource(R.string.action_edit),
                                        tint = ModBoxColors.TextPrimary,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                                IconButton(onClick = {
                                    AppRepository.deleteProfile(profile.id)
                                    onToast(res.getString(R.string.toast_removed_fmt, profile.name))
                                }) {
                                    Icon(
                                        Icons.Rounded.DeleteOutline,
                                        contentDescription = stringResource(R.string.action_delete),
                                        tint = ModBoxColors.Red,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showImportDialog) {
        val defaultSubName = stringResource(R.string.import_tab_sub)
        ImportConfigDialog(
            onDismiss = { showImportDialog = false },
            onImportText = { raw ->
                val parsed = UriParser.parseText(raw)
                if (parsed.isEmpty()) {
                    onToast(res.getString(R.string.toast_import_parse_failed))
                } else {
                    val n = AppRepository.addProfiles(parsed)
                    onToast(res.getString(R.string.toast_imported_servers_fmt, n))
                    showImportDialog = false
                }
            },
            onImportSubscription = { name, url ->
                scope.launch {
                    try {
                        val sub = SubscriptionItem(name = name.ifBlank { defaultSubName }, url = url.trim())
                        val list = withContext(Dispatchers.IO) { UriParser.fetchSubscription(sub.url, sub.id) }
                        if (list.isEmpty()) {
                            onToast(res.getString(R.string.toast_sub_empty))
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

    if (showWgConfDialog) {
        ImportWireguardConfDialog(
            onDismiss = { showWgConfDialog = false },
            onImport = { name, confText, chainOverActive, enableGlobalChain ->
                val detour = if (chainOverActive) WarpGenerator.ACTIVE_DETOUR_ID else ""
                val parsed = UriParser.parseWireguardConf(
                    confText = confText,
                    name = name,
                    detourProfileId = detour
                )
                if (parsed == null) {
                    onToast(res.getString(R.string.toast_wg_invalid))
                } else {
                    AppRepository.upsertProfile(parsed)
                    if (enableGlobalChain) {
                        AppRepository.updateEngineSettings {
                            it.copy(warpChainEnabled = true, warpProfileId = parsed.id)
                        }
                        if (isConnected) onReconnect()
                    }
                    val dnsNote = AppRepository.extractWgDns(parsed).takeIf { it.isNotBlank() }?.let { " (DNS $it)" } ?: ""
                    val suffix = if (enableGlobalChain) res.getString(R.string.toast_wg_imported_chain_suffix) else ""
                    onToast(res.getString(R.string.toast_wg_imported_fmt, parsed.name) + dnsNote + suffix)
                    showWgConfDialog = false
                }
            }
        )
    }

    if (showEditor) {
        ServerEditorDialog(
            initialProfile = editorTarget,
            allProfiles = store.profiles,
            isConnected = isConnected,
            onDismiss = { showEditor = false },
            onSave = { saved, reconnectAfter ->
                AppRepository.upsertProfile(saved)
                showEditor = false
                if (reconnectAfter) {
                    AppRepository.selectProfile(saved.id)
                    if (isConnected) {
                        onReconnect()
                    } else {
                        onToast(res.getString(R.string.toast_saved_selected_fmt, saved.name))
                    }
                } else {
                    onToast(res.getString(R.string.toast_saved_fmt, saved.name))
                }
            },
            onToast = onToast
        )
    }
}

@Composable
private fun ImportWireguardConfDialog(
    onDismiss: () -> Unit,
    onImport: (name: String, confText: String, chainOverActive: Boolean, enableGlobalChain: Boolean) -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    var name by remember { mutableStateOf("") }
    var confText by remember { mutableStateOf("") }
    var chainOverActive by remember { mutableStateOf(true) }
    var enableGlobalChain by remember { mutableStateOf(true) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = ModBoxColors.BgElevated,
        title = {
            Text(
                stringResource(R.string.import_wg_title),
                fontWeight = FontWeight.Bold,
                color = ModBoxColors.TextPrimary
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.import_wg_name_label)) },
                    placeholder = { Text(stringResource(R.string.import_wg_name_placeholder)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                LtrBox {
                    OutlinedTextField(
                        value = confText,
                        onValueChange = { confText = it },
                        label = { Text(stringResource(R.string.import_wg_conf_label)) },
                        placeholder = {
                            Text("[Interface]\nPrivateKey = ...\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = ...\nEndpoint = ...:51820")
                        },
                        minLines = 6,
                        maxLines = 12,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            stringResource(R.string.import_wg_chain_title),
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = ModBoxColors.TextPrimary
                        )
                        Text(
                            stringResource(R.string.import_wg_chain_desc),
                            fontSize = 11.sp,
                            color = ModBoxColors.TextMuted
                        )
                    }
                    Switch(checked = chainOverActive, onCheckedChange = { chainOverActive = it })
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            stringResource(R.string.import_wg_enable_title),
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = ModBoxColors.TextPrimary
                        )
                        Text(
                            stringResource(R.string.import_wg_enable_desc),
                            fontSize = 11.sp,
                            color = ModBoxColors.TextMuted
                        )
                    }
                    Switch(checked = enableGlobalChain, onCheckedChange = { enableGlobalChain = it })
                }
            }
        },
        confirmButton = {
            Button(
                enabled = confText.isNotBlank(),
                onClick = { onImport(name, confText, chainOverActive, enableGlobalChain) },
                colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
            ) {
                Text(stringResource(R.string.import_wg_confirm), fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) }
        }
    )
}
