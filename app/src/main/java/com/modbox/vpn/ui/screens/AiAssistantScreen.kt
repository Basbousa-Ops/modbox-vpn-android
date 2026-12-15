package com.modbox.vpn.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.modbox.vpn.R
import com.modbox.vpn.core.AiAssistantEngine
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.AiChatMessage
import com.modbox.vpn.model.AiSettings
import com.modbox.vpn.model.AiToolCallRecord
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.ui.components.LtrBox
import com.modbox.vpn.ui.components.LtrText
import com.modbox.vpn.ui.theme.ModBoxColors
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun AiAssistantScreen(
    onToast: (String) -> Unit,
    onBack: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val res = context.resources
    val scope = rememberCoroutineScope()
    val accent = MaterialTheme.colorScheme.primary
    val listState = rememberLazyListState()

    val aiSettings by AppRepository.aiSettings.collectAsStateWithLifecycle()
    val messages by AppRepository.aiMessages.collectAsStateWithLifecycle()
    val isConnected by remember {
        AppRepository.vpnState
            .map { it.phase == ConnectionPhase.CONNECTED || it.phase == ConnectionPhase.CONNECTING }
            .distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = AppRepository.vpnState.value.phase.let {
            it == ConnectionPhase.CONNECTED || it == ConnectionPhase.CONNECTING
        }
    )

    val isConfigured = aiSettings.endpointUrl.isNotBlank() && aiSettings.model.isNotBlank()
    var showEndpointConfig by remember { mutableStateOf(!isConfigured) }

    var apiFormat by remember(aiSettings.apiFormat) { mutableStateOf(aiSettings.apiFormat) }
    var endpointUrl by remember(aiSettings.endpointUrl) { mutableStateOf(aiSettings.endpointUrl) }
    var apiKey by remember(aiSettings.apiKey) { mutableStateOf(aiSettings.apiKey) }
    var showApiKey by remember { mutableStateOf(false) }
    var modelName by remember(aiSettings.model) { mutableStateOf(aiSettings.model) }
    var routeViaVpn by remember(aiSettings.routeViaVpn) { mutableStateOf(aiSettings.routeViaVpn) }
    var customHeadersJson by remember(aiSettings.customHeadersJson) { mutableStateOf(aiSettings.customHeadersJson) }
    var systemPrompt by remember(aiSettings.systemPrompt) { mutableStateOf(aiSettings.systemPrompt) }

    var fetchedModels by remember { mutableStateOf<List<String>>(emptyList()) }
    var isFetchingModels by remember { mutableStateOf(false) }
    var isTestingEndpoint by remember { mutableStateOf(false) }
    var endpointTestResult by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

    var draftMessage by remember { mutableStateOf("") }
    var isSending by remember { mutableStateOf(false) }
    var toolProgress by remember { mutableStateOf<String?>(null) }
    var lastSendError by remember { mutableStateOf<String?>(null) }

    val thinkingText = stringResource(R.string.ai_thinking)

    fun currentDraftSettings(): AiSettings = aiSettings.copy(
        endpointUrl = endpointUrl.trim(),
        apiFormat = apiFormat.trim().lowercase(Locale.US),
        apiKey = apiKey.trim(),
        model = modelName.trim(),
        customHeadersJson = customHeadersJson.trim(),
        systemPrompt = systemPrompt.trim(),
        routeViaVpn = routeViaVpn
    )

    fun triggerSend(textToSend: String) {
        val text = textToSend.trim()
        if (text.isEmpty() || isSending) return
        val latestSettings = AppRepository.aiSettings.value
        if (latestSettings.endpointUrl.isBlank() || latestSettings.model.isBlank()) {
            showEndpointConfig = true
            onToast(res.getString(R.string.toast_ai_configure_first))
            return
        }
        draftMessage = ""
        lastSendError = null
        isSending = true
        toolProgress = thinkingText
        scope.launch {
            val result = AiAssistantEngine.sendMessage(
                context = context,
                userText = text,
                onToolProgress = { step -> toolProgress = step }
            )
            isSending = false
            toolProgress = null
            result.onFailure { err ->
                lastSendError = err.message ?: "Request failed"
                onToast(err.message ?: "Request failed")
            }
        }
    }

    LaunchedEffect(messages.size, isSending) {
        val totalItems = messages.size + (if (isSending) 1 else 0)
        if (totalItems > 0) {
            runCatching { listState.animateScrollToItem(totalItems - 1) }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.weight(1f)
            ) {
                if (onBack != null) {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                            tint = ModBoxColors.TextPrimary
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.ai_title),
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        color = ModBoxColors.TextPrimary
                    )
                    val routeMode = stringResource(
                        if (aiSettings.routeViaVpn && isConnected) R.string.ai_route_vpn else R.string.ai_route_direct
                    )
                    val subtitle = if (isConfigured) {
                        "${aiSettings.apiFormat.uppercase(Locale.US)} • ${aiSettings.model} • $routeMode"
                    } else {
                        stringResource(R.string.ai_subtitle_unconfigured)
                    }
                    Text(
                        text = subtitle,
                        fontSize = 12.sp,
                        color = if (isConfigured) accent else ModBoxColors.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { showEndpointConfig = !showEndpointConfig },
                    border = BorderStroke(1.dp, if (showEndpointConfig || !isConfigured) accent else ModBoxColors.Border)
                ) {
                    Icon(
                        if (showEndpointConfig) Icons.Rounded.ExpandLess else Icons.Rounded.Tune,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                        tint = if (showEndpointConfig || !isConfigured) accent else ModBoxColors.TextPrimary
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        stringResource(R.string.ai_btn_endpoint),
                        color = if (showEndpointConfig || !isConfigured) accent else ModBoxColors.TextPrimary
                    )
                }
                OutlinedButton(
                    enabled = messages.isNotEmpty() && !isSending,
                    onClick = {
                        AppRepository.clearAiMessages()
                        lastSendError = null
                        onToast(res.getString(R.string.toast_ai_cleared))
                    }
                ) {
                    Icon(Icons.Rounded.DeleteSweep, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_clear))
                }
            }
        }

        AnimatedVisibility(visible = showEndpointConfig) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = ModBoxColors.Card,
                border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 440.dp)
            ) {
                Column(
                    modifier = Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(stringResource(R.string.ai_endpoint_setup), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                        if (isConfigured) {
                            TextButton(onClick = { showEndpointConfig = false }) {
                                Text(stringResource(R.string.action_close))
                            }
                        }
                    }

                    Text(stringResource(R.string.ai_api_format), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            "openai" to stringResource(R.string.ai_format_openai),
                            "anthropic" to stringResource(R.string.ai_format_anthropic),
                            "gemini" to stringResource(R.string.ai_format_gemini)
                        ).forEach { (id, label) ->
                            FilterChip(
                                selected = apiFormat == id,
                                onClick = {
                                    apiFormat = id
                                    endpointTestResult = null
                                },
                                label = { Text(label) }
                            )
                        }
                    }

                    val urlPlaceholder = when (apiFormat) {
                        "anthropic" -> "https://api.anthropic.com/v1"
                        "gemini" -> "https://generativelanguage.googleapis.com/v1beta"
                        else -> "https://api.openai.com/v1 or http://192.168.1.10:11434/v1"
                    }
                    LtrBox {
                        OutlinedTextField(
                            value = endpointUrl,
                            onValueChange = {
                                endpointUrl = it
                                endpointTestResult = null
                            },
                            label = { Text(stringResource(R.string.ai_endpoint_url_label)) },
                            placeholder = { Text(urlPlaceholder) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    LtrBox {
                        OutlinedTextField(
                            value = apiKey,
                            onValueChange = {
                                apiKey = it
                                endpointTestResult = null
                            },
                            label = { Text(stringResource(R.string.ai_api_key_label)) },
                            singleLine = true,
                            visualTransformation = if (showApiKey) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { showApiKey = !showApiKey }) {
                                    Icon(
                                        if (showApiKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                        contentDescription = null
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        LtrBox {
                            OutlinedTextField(
                                value = modelName,
                                onValueChange = {
                                    modelName = it
                                    endpointTestResult = null
                                },
                                label = { Text(stringResource(R.string.ai_model_name_label)) },
                                placeholder = {
                                    Text(
                                        when (apiFormat) {
                                            "anthropic" -> "claude-3-7-sonnet-latest"
                                            "gemini" -> "gemini-2.5-flash"
                                            else -> "gpt-4o-mini / deepseek-chat"
                                        }
                                    )
                                },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        FilledTonalButton(
                            enabled = !isFetchingModels && endpointUrl.isNotBlank(),
                            onClick = {
                                isFetchingModels = true
                                endpointTestResult = null
                                val draft = currentDraftSettings()
                                scope.launch {
                                    val result = AiAssistantEngine.fetchModels(draft)
                                    isFetchingModels = false
                                    result.onSuccess { list ->
                                        fetchedModels = list
                                        if (list.isNotEmpty() && modelName.isBlank()) {
                                            modelName = list.first()
                                        }
                                        onToast(
                                            if (list.isNotEmpty()) "${list.size} model(s)"
                                            else "0 models"
                                        )
                                    }.onFailure { err ->
                                        endpointTestResult = false to (err.message ?: "Failed")
                                        onToast(err.message ?: "Failed")
                                    }
                                }
                            }
                        ) {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(stringResource(if (isFetchingModels) R.string.ai_loading else R.string.ai_fetch_models))
                        }
                    }

                    if (fetchedModels.isNotEmpty()) {
                        Text(
                            text = stringResource(R.string.ai_tap_model_fmt, fetchedModels.size),
                            fontSize = 11.5.sp,
                            color = ModBoxColors.TextMuted
                        )
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            fetchedModels.take(40).forEach { m ->
                                FilterChip(
                                    selected = modelName == m,
                                    onClick = { modelName = m },
                                    label = { LtrText(m, fontSize = 11.5.sp) }
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text(stringResource(R.string.ai_route_via_vpn), fontSize = 13.5.sp, color = ModBoxColors.TextPrimary)
                            Text(
                                text = stringResource(R.string.ai_route_via_vpn_desc_fmt, AppRepository.engineSettings.value.mixedPort),
                                fontSize = 11.5.sp,
                                color = ModBoxColors.TextMuted
                            )
                        }
                        Switch(checked = routeViaVpn, onCheckedChange = { routeViaVpn = it })
                    }

                    LtrBox {
                        OutlinedTextField(
                            value = customHeadersJson,
                            onValueChange = {
                                customHeadersJson = it
                                endpointTestResult = null
                            },
                            label = { Text(stringResource(R.string.ai_extra_headers_label)) },
                            placeholder = { Text("{\"HTTP-Referer\": \"https://modbox.app\"}") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    OutlinedTextField(
                        value = systemPrompt,
                        onValueChange = { systemPrompt = it },
                        label = { Text(stringResource(R.string.ai_system_prompt_label)) },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )

                    endpointTestResult?.let { (ok, msg) ->
                        val statusColor = if (ok) ModBoxColors.Green else ModBoxColors.Red
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = statusColor.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, statusColor.copy(alpha = 0.45f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    if (ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = statusColor,
                                    modifier = Modifier.size(18.dp)
                                )
                                Text(msg, color = statusColor, fontSize = 12.sp)
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            enabled = !isTestingEndpoint && endpointUrl.isNotBlank(),
                            onClick = {
                                val draft = currentDraftSettings()
                                AppRepository.updateAiSettings { draft }
                                isTestingEndpoint = true
                                endpointTestResult = null
                                scope.launch {
                                    val result = AiAssistantEngine.testConnection(draft)
                                    isTestingEndpoint = false
                                    result.onSuccess { msg ->
                                        endpointTestResult = true to msg
                                    }.onFailure { err ->
                                        endpointTestResult = false to (err.message ?: "Failed")
                                    }
                                }
                            }
                        ) {
                            Icon(Icons.Rounded.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(if (isTestingEndpoint) R.string.ai_btn_testing else R.string.ai_btn_test))
                        }
                        Button(
                            onClick = {
                                val draft = currentDraftSettings()
                                AppRepository.updateAiSettings { draft }
                                onToast(res.getString(R.string.toast_ai_saved))
                                if (draft.endpointUrl.isNotBlank() && draft.model.isNotBlank()) {
                                    showEndpointConfig = false
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                        ) {
                            Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.action_save), fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (messages.isEmpty() && !isSending) {
                EmptyAssistantWelcome(
                    onPickPrompt = { prompt ->
                        if (isConfigured) {
                            triggerSend(prompt)
                        } else {
                            draftMessage = prompt
                            showEndpointConfig = true
                            onToast(res.getString(R.string.toast_ai_configure_first))
                        }
                    }
                )
            } else {
                LazyColumn(
                    state = listState,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(messages, key = { it.id }) { msg ->
                        ChatMessageBubble(
                            message = msg,
                            onCopy = { text ->
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("ModBox AI Reply", text))
                                onToast(res.getString(R.string.toast_ai_copied))
                            }
                        )
                    }
                    if (isSending) {
                        item(key = "loading_indicator") {
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = ModBoxColors.Card,
                                border = BorderStroke(1.dp, accent.copy(alpha = 0.4f))
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    CircularProgressIndicator(
                                        color = accent,
                                        strokeWidth = 2.2.dp,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Text(
                                        text = toolProgress ?: thinkingText,
                                        color = ModBoxColors.TextPrimary,
                                        fontSize = 12.5.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        lastSendError?.let { errText ->
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = ModBoxColors.Red.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, ModBoxColors.Red.copy(alpha = 0.4f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = errText,
                        color = ModBoxColors.Red,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = { lastSendError = null }, modifier = Modifier.size(24.dp)) {
                        Icon(Icons.Rounded.Close, contentDescription = stringResource(R.string.action_close), tint = ModBoxColors.Red, modifier = Modifier.size(16.dp))
                    }
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedTextField(
                value = draftMessage,
                onValueChange = { draftMessage = it },
                placeholder = { Text(stringResource(R.string.ai_composer_hint)) },
                minLines = 1,
                maxLines = 4,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.weight(1f)
            )
            Button(
                enabled = !isSending && draftMessage.isNotBlank(),
                onClick = { triggerSend(draftMessage) },
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 18.dp, vertical = 15.dp),
                colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
            ) {
                Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = null, modifier = Modifier.size(18.dp))
            }
        }
    }
}

@Composable
private fun EmptyAssistantWelcome(onPickPrompt: (String) -> Unit) {
    val accent = MaterialTheme.colorScheme.primary
    val quickPrompts = listOf(
        stringResource(R.string.ai_prompt_1),
        stringResource(R.string.ai_prompt_2),
        stringResource(R.string.ai_prompt_3),
        stringResource(R.string.ai_prompt_4),
        stringResource(R.string.ai_prompt_5)
    )

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = ModBoxColors.Card,
        border = BorderStroke(1.dp, ModBoxColors.Border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(Icons.Rounded.AutoAwesome, contentDescription = null, tint = accent, modifier = Modifier.size(28.dp))
                Column {
                    Text(
                        text = stringResource(R.string.ai_welcome_title),
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp,
                        color = ModBoxColors.TextPrimary
                    )
                    Text(
                        text = stringResource(R.string.ai_welcome_desc),
                        fontSize = 12.sp,
                        color = ModBoxColors.TextMuted
                    )
                }
            }

            Text(
                text = stringResource(R.string.ai_quick_starters),
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = ModBoxColors.TextMuted
            )
            quickPrompts.forEach { prompt ->
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = ModBoxColors.BgElevated,
                    border = BorderStroke(1.dp, ModBoxColors.Border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onPickPrompt(prompt) }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = prompt,
                            color = ModBoxColors.TextPrimary,
                            fontSize = 13.sp,
                            modifier = Modifier.weight(1f).padding(end = 8.dp)
                        )
                        Icon(
                            Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ChatMessageBubble(
    message: AiChatMessage,
    onCopy: (String) -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    val isUser = message.role == "user"
    val timeFmt = remember { SimpleDateFormat("HH:mm", Locale.US) }
    var toolsExpanded by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = if (isUser) Alignment.End else Alignment.Start
    ) {
        Surface(
            shape = RoundedCornerShape(
                topStart = 16.dp,
                topEnd = 16.dp,
                bottomStart = if (isUser) 16.dp else 4.dp,
                bottomEnd = if (isUser) 4.dp else 16.dp
            ),
            color = if (isUser) accent.copy(alpha = 0.16f) else ModBoxColors.Card,
            border = BorderStroke(1.dp, if (isUser) accent.copy(alpha = 0.45f) else ModBoxColors.Border),
            modifier = Modifier.widthIn(max = 640.dp)
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (message.toolCalls.isNotEmpty()) {
                    ToolCallsBadge(
                        toolCalls = message.toolCalls,
                        expanded = toolsExpanded,
                        onToggle = { toolsExpanded = !toolsExpanded }
                    )
                }

                SelectionContainer {
                    Text(
                        text = message.content,
                        color = ModBoxColors.TextPrimary,
                        fontSize = 13.5.sp,
                        lineHeight = 19.sp
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "${stringResource(if (isUser) R.string.ai_you else R.string.ai_assistant)} • ${timeFmt.format(Date(message.timestamp))}",
                        color = ModBoxColors.TextMuted,
                        fontSize = 10.5.sp
                    )
                    if (!isUser) {
                        Text(
                            text = stringResource(R.string.action_copy),
                            color = accent,
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.clickable { onCopy(message.content) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ToolCallsBadge(
    toolCalls: List<AiToolCallRecord>,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    val accent = MaterialTheme.colorScheme.primary
    val allOk = toolCalls.all { it.ok }
    val badgeColor = if (allOk) accent else ModBoxColors.Red

    Surface(
        shape = RoundedCornerShape(10.dp),
        color = ModBoxColors.BgElevated,
        border = BorderStroke(1.dp, badgeColor.copy(alpha = 0.4f)),
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onToggle() }
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        Icons.Rounded.Build,
                        contentDescription = null,
                        tint = badgeColor,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = stringResource(R.string.ai_tool_actions_fmt, toolCalls.size),
                        color = badgeColor,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Icon(
                    if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = ModBoxColors.TextMuted,
                    modifier = Modifier.size(16.dp)
                )
            }

            if (expanded) {
                Spacer(Modifier.height(6.dp))
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    toolCalls.forEach { tc ->
                        Row(
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                if (tc.ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                contentDescription = null,
                                tint = if (tc.ok) ModBoxColors.Green else ModBoxColors.Red,
                                modifier = Modifier.size(14.dp).padding(top = 2.dp)
                            )
                            Column {
                                LtrText(
                                    text = tc.name,
                                    color = ModBoxColors.TextPrimary,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    fontFamily = FontFamily.Monospace
                                )
                                if (tc.summary.isNotBlank()) {
                                    Text(
                                        text = tc.summary,
                                        color = ModBoxColors.TextMuted,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
