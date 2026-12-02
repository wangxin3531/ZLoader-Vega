package org.matrix.vector.manager.data.repository

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.matrix.vector.manager.data.github.FrameworkRelease
import org.matrix.vector.manager.data.github.GitHubRepository
import org.matrix.vector.manager.data.model.buildStamp

/**
 * Whether a newer build of the framework exists, and which one this reader may be offered.
 *
 * **The channel is derived, not configured.** A preference would be a second source of truth about
 * something the device can simply be asked: someone who flashed a canary once and never changed a
 * setting would keep being offered canaries, and someone on a release build who toggled the setting
 * out of curiosity would be offered nightlies. Neither is what they are running.
 *
 * A build is a canary if either is true:
 *
 * - a `canary-<versionCode>` release exists for exactly this version code, which is the direct
 *   evidence; or
 * - this version code is *higher than the newest stable release*, which catches the canary that has
 *   aged out of the rolling five prereleases and would otherwise look like a release build. It also
 *   correctly classifies a locally built development copy, which is ahead of everything published.
 *
 * A reader on a release build is never *offered* a canary. That is the whole point of the
 * distinction: a nightly is not something to be nudged towards. It is not a ban on installing one —
 * the canary list exists to be acted on, and [FrameworkUpdateState.catalog] keeps both channels so
 * a build asked for by name can still be found. Only the unasked-for offer is filtered.
 */
class FrameworkUpdateRepository(private val github: GitHubRepository) {

    private val _state = MutableStateFlow(FrameworkUpdateState())
    val state: StateFlow<FrameworkUpdateState> = _state.asStateFlow()

    /**
     * Vector-ZD：直接返回"无更新"，不发出任何更新请求。
     *
     * 定制版由本项目自行发版，上游 `JingMatrix/Vector` 的 Releases 对这台设备没有意义；
     * 一旦拉取，管理器就会在首页给出"可升级"的箭头，误点即用原版覆盖定制版。
     * 因此这里连 `github.frameworkReleases` 都不再调用——`catalog` 恒为空，
     * 首页与 canary 页自然没有可安装的目标。
     */
    suspend fun refresh(
        installedVersionCode: Long,
        installedCommit: String? = null,
        freshness: GitHubRepository.Freshness = GitHubRepository.Freshness.Revalidate,
    ) {
        // 只记录"我在跑哪个版本"，供状态页展示；不产生网络请求，也不产生 available。
        _state.value =
            FrameworkUpdateState(
                installedVersionCode = installedVersionCode,
                installedCommit = installedCommit,
            )
    }
}

/**
 * What is known about framework updates right now.
 *
 * [available] is null both when nothing newer exists and before anything has been fetched. Nothing
 * asks the two apart: the screens that read this show an update when there is one and say nothing
 * when there is not, which is the same answer either way.
 */
data class FrameworkUpdateState(
    val installedVersionCode: Long = 0,
    /**
     * The build stamp the running daemon reports, when it recorded one.
     *
     * Not a bare hash: it names where the build came from as well as what commit it was made from,
     * in one of the shapes [buildStamp] reads. Nothing here compares it as a string.
     */
    val installedCommit: String? = null,
    val available: FrameworkRelease? = null,
    /**
     * Every published build, both channels, newest first — including ones older than the installed
     * one, and, for a reader on a release build, the canaries they are not being offered.
     *
     * Kept whole because a canary the reader picked off the canary page has to be resolvable by
     * version code. Filtering it out here is what made that tap land on the newest *release*
     * instead: the number named a build the screen had thrown away, so the selection fell through
     * to the channel's default and a reader who asked for a nightly was shown the stable release
     * they were already running.
     */
    val catalog: List<FrameworkRelease> = emptyList(),
    /** Whether the running build is itself a canary, by the rule the repository documents. */
    val onCanary: Boolean = false,
) {
    /** What this reader is offered unasked: their own channel, newest first. */
    val history: List<FrameworkRelease>
        get() = catalog.filter { onCanary || !it.isCanary }

    /** Vector-ZD：恒为 false —— 离线版不存在"可升级"这一状态。 */
    val hasUpdate: Boolean
        get() = false
}

/** Where a release sits relative to what is installed. */
enum class ReleaseDirection {
    Newer,
    Installed,
    Older,
}

/**
 * Whether the running build is something other than the one this release published.
 *
 * Only askable when both sides recorded a commit: the canaries carry a SHA, a hand-made release
 * carries a branch name, and a build made before this existed carries nothing. "I cannot tell" is a
 * third answer and is reported as false rather than as divergence.
 *
 * What the framework reports is a *build stamp*, not a bare hash, so the commit is read out of it
 * before anything is compared. Comparing the whole stamp is what #809 left behind: a CI stamp
 * carries the repository as well, no release SHA matches that, and so every canary reader was told
 * they were running "same number, other build" against the very release they had flashed, with no
 * row anywhere marked as installed.
 */
fun FrameworkUpdateState.divergesFrom(release: FrameworkRelease?): Boolean {
    if (release == null || release.versionCode != installedVersionCode) return false
    val mine = buildStamp(installedCommit ?: return false)
    if (mine.commit == null || release.commit == null) return false
    return !mine.isCommit(release.commit)
}
