package org.matrix.vector.daemon.env

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Log
import org.matrix.vector.daemon.BuildConfig
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.io.Writer

/**
 * Vector-ZD v1.4.0 — 作用域直连推送客户端。
 *
 * 每次作用域/模块开关落盘后，把当前所有已启用模块的作用包名汇总，
 * 通过 Unix domain socket 推送给 ZLoader-Vega 的 `bin/zloader`（scope.sock 服务端）。
 * 服务端收到后立即原子刷新 eBPF map，实现毫秒级、零轮询、零重启生效。
 *
 * 设计红线：
 *  - 纯异步（调用方用 VectorDaemon.scope.launch），socket 超时 1 秒；
 *  - socket 暂不可达时静默忽略，绝不阻塞 vectord 主业务，也绝不抛异常到调用方；
 *  - 使用 android.net.LocalSocket（minSdk 27，不能用 java.net.UnixDomainSocketAddress）。
 */
object ScopePushClient {
  private const val TAG = "VectorScopePush"
  private const val SOCKET_PATH = "/dev/zloader-lsposed/scope.sock"
  private const val TIMEOUT_MS = 1000

  // 包名 → UID 的固定映射（这些是 Framework  resident 进程，没有普通安装包 UID）。
  private val FIXED_UIDS =
      mapOf(
          "android" to 1000,
          "system" to 1000,
          "com.android.phone" to 1001,
          "com.android.phone:shell" to 1001,
          "org.matrix.vector.manager" to BuildConfig.MANAGER_INJECTED_UID,
      )

  /**
   * 推送作用域。
   * @param packageNames 已启用模块作用到的所有包名（来自数据库 scope 表）。
   * @param uidHints 已知的包名→UID 映射（来自 ConfigCache 的 ProcessScope.uid），优先于固定表。
   */
  fun push(packageNames: Collection<String>, uidHints: Map<String, Int> = emptyMap()) {
    var socket: LocalSocket? = null
    try {
      socket = LocalSocket()
      socket.connect(
          LocalSocketAddress(SOCKET_PATH, LocalSocketAddress.Namespace.FILESYSTEM),
          TIMEOUT_MS)

      val out: Writer = OutputStreamWriter(socket.outputStream, Charsets.UTF_8)
      // 极简纯文本行协议：SYNC_SCOPE\n  uid:N / 包名 / *  逐行  END\n
      out.write("SYNC_SCOPE\n")

      val seen = HashSet<String>()
      // 1) 始终包含的两个基础条目：管理器自身 + uid:2000（shell / 多用户根）
      val base = listOf("uid:${BuildConfig.MANAGER_INJECTED_UID}", "uid:2000")
      base.forEach { if (seen.add(it)) out.write("$it\n") }

      // 2) 汇总作用域包名：优先用已知 uid，其次固定映射，最后原样写包名（服务端查 packages.list）
      packageNames.forEach { pkg ->
        val line =
            when {
              uidHints[pkg] != null -> "uid:${uidHints[pkg]}"
              pkg == "*" -> "*"
              FIXED_UIDS.containsKey(pkg) -> "uid:${FIXED_UIDS[pkg]}"
              else -> pkg
            }
        if (seen.add(line)) out.write("$line\n")
      }

      out.write("END\n")
      out.flush()

      // 读回复（OK added=A removed=R total=T），仅用于日志；失败不影响主流程
      val reader = BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8))
      val reply = reader.readLine()
      Log.d(TAG, "scope pushed (${seen.size} entries): $reply")
    } catch (e: Exception) {
      // socket 尚未就绪 / 权限不足 / 对方不存在 —— 静默忽略
      Log.d(TAG, "scope push skipped: ${e.message}")
    } finally {
      try { socket?.close() } catch (_: Exception) {}
    }
  }
}
