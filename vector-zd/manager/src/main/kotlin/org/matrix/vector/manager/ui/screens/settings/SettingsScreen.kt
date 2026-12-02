package org.matrix.vector.manager.ui.screens.settings

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.Notes
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.matrix.vector.manager.BuildConfig
import org.matrix.vector.manager.R
import org.matrix.vector.manager.data.repository.LaunchShortcut
import org.matrix.vector.manager.di.ServiceLocator
import org.matrix.vector.manager.ui.screens.home.HomeAppearanceSheet
import org.matrix.vector.manager.ui.screens.home.LanguageSheet

/**
 * 设置页（beta8 起取代底栏原来的「日志」）。
 *
 * 结构照 LSPosed 的分组卡片：管理器与寄生模式 / 备份与恢复 / 外观与通用 / 关于与仓库。
 * 日志没有删，只是降级成「外观与通用」里的一个次级入口；默认仍然静音，
 * 这个页面本身不产生任何日志。
 *
 * 关于「默认自动开启」：`enable_status_notification` 在守护进程侧的默认值是 true
 * （PreferenceStore 里 `?: true`），所以全新安装不需要用户先找到开关；这里读的是同一个值，
 * 首次进入时若守护进程还没起来，就先按 true 显示，避免开关与通知栏里的实际状态相反。
 */
@Composable
fun SettingsScreen(
    onOpenLogs: () -> Unit,
    onOpenUrl: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbars = remember { SnackbarHostState() }
    val daemon = ServiceLocator.daemon

    var statusNotification by remember { mutableStateOf(true) }
    var shortcutPinned by remember { mutableStateOf(LaunchShortcut.isPinned(context)) }
    val shortcutSupported = remember { LaunchShortcut.isSupported(context) }
    val parasitic = remember { LaunchShortcut.isParasitic(context) }

    LaunchedEffect(Unit) {
        daemon.isStatusNotificationEnabled().onSuccess { statusNotification = it }
    }

    var showAppearance by remember { mutableStateOf(false) }
    var showLanguage by remember { mutableStateOf(false) }

    fun toast(text: String) {
        scope.launch { snackbars.showSnackbar(text) }
    }

    val exportLauncher =
        rememberLauncherForActivityResult(
            ActivityResultContracts.CreateDocument("application/json")
        ) { uri ->
            if (uri == null) return@rememberLauncherForActivityResult
            scope.launch {
                ServiceLocator.backup
                    .backupTo(uri)
                    .onSuccess { count ->
                        toast(
                            if (count == 0) context.getString(R.string.zd_settings_export_empty)
                            else context.getString(R.string.zd_settings_export_done, count)
                        )
                    }
                    .onFailure { toast(context.getString(R.string.zd_settings_export_failed)) }
            }
        }

    val importLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@rememberLauncherForActivityResult
            scope.launch {
                ServiceLocator.backup
                    .restoreFrom(uri)
                    .onSuccess { outcome ->
                        toast(
                            context.getString(
                                R.string.zd_settings_import_done,
                                outcome.restored,
                                outcome.skipped,
                            )
                        )
                    }
                    .onFailure { toast(context.getString(R.string.zd_settings_import_failed)) }
            }
        }

    Scaffold(snackbarHost = { SnackbarHost(snackbars) }) { innerPadding ->
        LazyColumn(
            modifier = modifier.padding(innerPadding).fillMaxWidth(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(22.dp),
        ) {
            item {
                Column {
                    Text(
                        text = stringResource(R.string.nav_settings),
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Vector-ZD ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            item {
                SettingsGroup(stringResource(R.string.zd_settings_group_manager)) {
                    InfoSetting(
                        title = stringResource(R.string.zd_settings_mode),
                        value =
                            stringResource(
                                if (parasitic) R.string.zd_settings_mode_parasitic
                                else R.string.zd_settings_mode_standalone
                            ),
                    )
                    Divider()
                    if (shortcutSupported) {
                        Setting(
                            title = stringResource(R.string.zd_settings_shortcut),
                            summary =
                                stringResource(
                                    if (shortcutPinned) R.string.zd_settings_shortcut_on
                                    else R.string.zd_settings_shortcut_off
                                ),
                            onClick = {
                                if (!shortcutPinned) {
                                    LaunchShortcut.request(context) {
                                        shortcutPinned = LaunchShortcut.isPinned(context)
                                    }
                                    // 系统确认框可能不回来（用户直接退出），回来时再核对一次。
                                    shortcutPinned = LaunchShortcut.isPinned(context)
                                }
                            },
                        )
                        Divider()
                    }
                    SwitchSetting(
                        title = stringResource(R.string.zd_settings_notification),
                        summary = stringResource(R.string.zd_settings_notification_desc),
                        checked = statusNotification,
                        onCheckedChange = { enabled ->
                            statusNotification = enabled
                            scope.launch {
                                daemon
                                    .setStatusNotificationEnabled(enabled)
                                    .onFailure {
                                        statusNotification = !enabled
                                        toast(
                                            context.getString(R.string.zd_settings_switch_failed)
                                        )
                                    }
                            }
                        },
                    )
                    if (parasitic) {
                        Divider()
                        Setting(
                            title = stringResource(R.string.zd_settings_install_manager),
                            summary = stringResource(R.string.zd_settings_install_manager_desc),
                            onClick = {
                                scope.launch {
                                    ServiceLocator.managerInstaller.install()
                                }
                            },
                        )
                    }
                }
            }

            item {
                SettingsGroup(stringResource(R.string.zd_settings_group_backup)) {
                    Setting(
                        title = stringResource(R.string.zd_settings_export),
                        summary = stringResource(R.string.zd_settings_export_desc),
                        onClick = {
                            exportLauncher.launch(
                                "vector-zd-backup-${BuildConfig.VERSION_CODE}.json"
                            )
                        },
                    )
                    Divider()
                    Setting(
                        title = stringResource(R.string.zd_settings_import),
                        summary = stringResource(R.string.zd_settings_import_desc),
                        onClick = {
                            importLauncher.launch(
                                arrayOf("application/json", "application/octet-stream")
                            )
                        },
                    )
                }
            }

            item {
                SettingsGroup(stringResource(R.string.zd_settings_group_general)) {
                    Setting(
                        title = stringResource(R.string.zd_settings_appearance),
                        summary = stringResource(R.string.zd_settings_appearance_desc),
                        icon = Icons.Rounded.Palette,
                        onClick = { showAppearance = true },
                    )
                    Divider()
                    Setting(
                        title = stringResource(R.string.zd_settings_language),
                        icon = Icons.Rounded.Language,
                        onClick = { showLanguage = true },
                    )
                    Divider()
                    Setting(
                        title = stringResource(R.string.zd_settings_logs),
                        summary = stringResource(R.string.zd_settings_logs_desc),
                        icon = Icons.AutoMirrored.Rounded.Notes,
                        onClick = onOpenLogs,
                    )
                }
            }

            item {
                SettingsGroup(stringResource(R.string.zd_settings_group_about)) {
                    InfoSetting(
                        title = stringResource(R.string.zd_settings_version),
                        value = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                    )
                    Divider()
                    InfoSetting(
                        title = stringResource(R.string.zd_settings_lineage),
                        value = stringResource(R.string.zd_settings_lineage_value),
                    )
                    Divider()
                    Setting(
                        title = stringResource(R.string.zd_settings_repo),
                        summary = stringResource(R.string.zd_settings_repo_desc),
                        value = stringResource(R.string.zd_settings_repo_value),
                        onClick = { onOpenUrl(REPOSITORY_URL) },
                    )
                }
            }
        }
    }

    if (showAppearance) {
        HomeAppearanceSheet(onDismiss = { showAppearance = false })
    }
    if (showLanguage) {
        LanguageSheet(onOpen = onOpenUrl, onDismiss = { showLanguage = false })
    }
}

private const val REPOSITORY_URL = "https://github.com/wangxin3531/ZLoader-Vega"

@Composable
private fun SettingsGroup(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 6.dp, bottom = 8.dp),
        )
        Card(
            shape = RoundedCornerShape(16.dp),
            colors =
                CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                ),
            elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
        ) {
            Column(content = content)
        }
    }
}

@Composable
private fun Divider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = 16.dp),
        thickness = 0.5.dp,
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
    )
}

@Composable
private fun Setting(
    title: String,
    summary: String? = null,
    value: String? = null,
    icon: ImageVector? = null,
    onClick: (() -> Unit)? = null,
) {
    Row(
        modifier =
            Modifier.fillMaxWidth()
                .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier)
                .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(14.dp))
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = MaterialTheme.typography.bodyLarge)
            if (summary != null) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (value != null) {
            Spacer(Modifier.width(12.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (onClick != null) {
            Spacer(Modifier.width(6.dp))
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun InfoSetting(title: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.width(96.dp),
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun SwitchSetting(
    title: String,
    summary: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier =
            Modifier.fillMaxWidth()
                .clickable { onCheckedChange(!checked) }
                .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = MaterialTheme.typography.bodyLarge)
            Spacer(Modifier.height(2.dp))
            Text(
                text = summary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
