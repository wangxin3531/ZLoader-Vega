package org.matrix.vector.manager.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.matrix.vector.manager.R

/**
 * Vector-ZD 的 LSPosed 风格「系统信息」卡片。
 *
 * 取代上游首页的 Get Involved / Recent Activity 区块，紧凑展示框架版本与 API、
 * 注入模式（eBPF + ptrace）、系统信息（Android / 内核 / ABI）与已启用模块统计。
 *
 * 血统说明写在卡片底部：本框架基于 Vector 源码构建（上游承袭 LSPosed），
 * 不与原版 LSPosed 混写，也不宣称替代任何一方的原生实现。
 */
@Composable
fun SystemInfoCard(
    frameworkVersion: String?,
    apiVersion: Int?,
    androidRelease: String,
    sdkInt: Int,
    kernelVersion: String,
    abi: String,
    enabledModuleCount: Int,
    modifier: Modifier = Modifier,
) {
    val unknown = stringResource(R.string.zd_unknown)
    val context = LocalContext.current
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
        Column(modifier = Modifier.padding(horizontal = 18.dp, vertical = 16.dp)) {
            Text(
                text = stringResource(R.string.zd_sysinfo_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.height(10.dp))
            InfoRow(stringResource(R.string.zd_framework_version), frameworkVersion ?: unknown)
            InfoRow(
                stringResource(R.string.zd_api_version),
                apiVersion?.let { "API $it" } ?: unknown,
            )
            InfoRow(
                stringResource(R.string.zd_inject_mode),
                stringResource(R.string.zd_inject_mode_value),
            )
            InfoRow(
                stringResource(R.string.zd_android),
                "$androidRelease (API $sdkInt)",
            )
            // 内核版本字符串很长（RMX5060 上是 6.1.128-android14-11-o-g163599eeb21c），
            // 允许折两行；点一下整行复制，方便直接粘到 issue 里。
            InfoRow(
                label = stringResource(R.string.zd_kernel_version),
                value = kernelVersion.ifEmpty { unknown },
                maxLines = 2,
                compact = true,
                onClick = if (kernelVersion.isEmpty()) null else {
                    {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE)
                            as? ClipboardManager
                        cm?.setPrimaryClip(
                            ClipData.newPlainText("kernel", kernelVersion)
                        )
                        Toast.makeText(context, R.string.zd_copied, Toast.LENGTH_SHORT).show()
                    }
                },
            )
            InfoRow(stringResource(R.string.zd_abi), abi.ifEmpty { unknown })
            InfoRow(stringResource(R.string.zd_enabled_modules), enabledModuleCount.toString())
            InfoRow(stringResource(R.string.zd_author), AUTHORS, compact = true)
            // 作用域与血统是两条脚注，不是信息行：加一条分割线把它们从上面的数据里分开，
            // 而不是靠 4dp 的空白让人自己猜边界。
            HorizontalDivider(
                modifier = Modifier.padding(top = 12.dp, bottom = 8.dp),
                thickness = 0.5.dp,
                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
            )
            Text(
                text = stringResource(R.string.zd_scope_hint),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            // 血统说明单独一行：Vector-ZD 是「基于 Vector 源码」的定制分支，
            // 不与原版 LSPosed 混写，也不宣称替代任何一方的原生实现。
            Text(
                text = stringResource(R.string.zd_lineage),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

/**
 * 首页底部的仓库入口。
 *
 * 单独一张卡片而不是塞进系统信息里：系统信息是「这台设备在跑什么」，
 * 仓库是「这东西从哪来、去哪反馈」，两者混排会让读者以为仓库也是只读信息。
 */
@Composable
fun RepositoryCard(onClick: () -> Unit, modifier: Modifier = Modifier) {
    Card(
        modifier = modifier.fillMaxWidth().clickable { onClick() },
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 18.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.zd_home_repo_title),
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = stringResource(R.string.zd_home_repo_value),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(12.dp))
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

/**
 * 一行「标签 / 值」。
 *
 * 布局要点：**宽度约束加在值上（`weight(1f)`），不是标签上**。
 * 旧版把 `weight(1f)` 给了标签，值只按内容测量；一旦值比剩余空间长，
 * 标签就被压成半个字。反过来之后标签永远拿它需要的宽度，值用剩下的空间，
 * 超长时按 [maxLines] 折行并右对齐——这是内核版本那一行能看的前提。
 */
@Composable
private fun InfoRow(
    label: String,
    value: String,
    maxLines: Int = 1,
    compact: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier)
            .padding(vertical = 4.dp),
        verticalAlignment = if (maxLines > 1) Alignment.Top else Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            // 固定最小宽度，而不是按内容测量：中文标签（作者/内核版本）与英文标签
            // 混排时，右列起点会在两种语言之间跳动；给一个下限后所有行都落在同一条线上。
            modifier = Modifier.widthIn(min = 72.dp),
        )
        Spacer(Modifier.width(16.dp))
        Text(
            text = value,
            style =
                if (compact) {
                    MaterialTheme.typography.bodyMedium.copy(
                        fontSize = 13.sp,
                        lineHeight = 17.sp,
                    )
                } else {
                    MaterialTheme.typography.bodyMedium
                },
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.End,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
}

/**
 * 0.1 内测版统一署名。
 *
 * 写上源码常量而不是从 module.prop 读：系统信息卡片在寄生管理器里也可能被渲染，
 * 那种场景拿不到模块目录，读文件会静默变成空行。
 */
private const val AUTHORS = "wangxin3531 / JingMatrix / LSPosed"
