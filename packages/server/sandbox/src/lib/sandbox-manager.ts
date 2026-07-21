import { isNil, tryCatch } from '@activepieces/core-utils'
import { type ApLogger } from '@activepieces/server-utils'
import { ApEnvironment, ExecutionMode, NetworkMode } from '@activepieces/shared'
import { createSandboxForJob, isIsolateMode } from './create-sandbox-for-job'
import { type ApiEgressResolution, createEgressNetns, EgressNetns, resolveApiEgressCached } from './sandbox/netns'
import { EgressInfo, Sandbox, SandboxLogger, SandboxStartOptions } from './sandbox/types'
import { SandboxSettings } from './types'

export function createSandboxManager({ boxId, basePath, getSettings, internalApiUrl }: { boxId: number, basePath: string, getSettings: () => SandboxSettings, internalApiUrl?: string }): SandboxManager {
    let currentSandbox: Sandbox | null = null
    let currentStart: Promise<void> | null = null
    let egressPromise: Promise<EgressNetns> | null = null
    let egressCacheKey: string | null = null
    let lastEgressRotationAt = 0
    let consecutiveEgressFailures = 0

    // Resolves the app API ONCE and derives the cache key from that same resolution, so the key always
    // describes the rules that get installed. Re-resolving separately in createEgressNetns could return a
    // different address set than the key recorded here, which would rotate on every subsequent job.
    async function resolveEgressState(log: SandboxLogger): Promise<{ cacheKey: string, apiEgress: ApiEgressResolution }> {
        const settings = getSettings()
        const apiEgress = await resolveApiEgressCached({ internalApiUrl, log })
        return {
            cacheKey: `${normalizeAllowListKey(settings.SSRF_ALLOW_LIST)}|${apiEgress.fingerprint}`,
            apiEgress,
        }
    }

    async function egressNeedsRotation(log: SandboxLogger): Promise<boolean> {
        const settings = getSettings()
        const strictIsolate = isIsolateMode(settings.EXECUTION_MODE as ExecutionMode) && settings.NETWORK_MODE === NetworkMode.STRICT
        if (!strictIsolate || isNil(egressCacheKey)) {
            return false
        }
        // A resolver that hands back a different address set each time would otherwise rotate on every
        // check, and each rotation tears down the netns AND kills the running child. Rate-limit it.
        if (Date.now() - lastEgressRotationAt < MIN_EGRESS_ROTATION_INTERVAL_MS) {
            return false
        }
        const { cacheKey } = await resolveEgressState(log)
        return egressCacheKey !== cacheKey
    }

    // A box whose egress setup keeps failing (leftover chain, wedged namespace, unreachable resolver) would
    // otherwise burn every job routed to it, instantly and forever, while the worker still reports healthy:
    // the readiness gate only covers the process-wide capability class, not one box going bad later.
    // Counting consecutive failures lets the poll loop back that box off instead.
    async function getEgress(log: SandboxLogger): Promise<EgressInfo | null> {
        const { data, error } = await tryCatch(() => resolveBoxEgress(log))
        if (error) {
            consecutiveEgressFailures++
            log.error(
                { boxId, consecutiveEgressFailures, error: String(error) },
                'Egress setup failed for this box',
            )
            throw error
        }
        consecutiveEgressFailures = 0
        return data ?? null
    }

    async function resolveBoxEgress(log: SandboxLogger): Promise<EgressInfo | null> {
        const settings = getSettings()
        const strictIsolate = isIsolateMode(settings.EXECUTION_MODE as ExecutionMode) && settings.NETWORK_MODE === NetworkMode.STRICT
        if (!strictIsolate) {
            return null
        }
        const { cacheKey, apiEgress } = await resolveEgressState(log)
        if (!isNil(egressPromise) && egressCacheKey !== cacheKey) {
            const pending = egressPromise
            egressPromise = null
            egressCacheKey = null
            lastEgressRotationAt = Date.now()
            const { data: handle } = await tryCatch(() => pending)
            if (!isNil(handle)) {
                await handle.destroy()
            }
        }
        if (isNil(egressPromise)) {
            egressCacheKey = cacheKey
            egressPromise = createEgressNetns({ log, boxId, internalApiUrl, allowList: settings.SSRF_ALLOW_LIST, apiEgress })
                .catch((err) => {
                    egressPromise = null
                    egressCacheKey = null
                    throw err
                })
        }
        const handle = await egressPromise
        return {
            netnsName: handle.netnsName,
            gatewayHost: handle.gatewayHost,
            callbackApiUrl: handle.callbackApiUrl,
            callbackPort: handle.callbackPort,
            apiAllow: handle.apiAllow,
            apiHostPin: handle.apiHostPin,
            fingerprint: handle.fingerprint,
        }
    }

    async function teardownEgress(log: ApLogger): Promise<void> {
        if (isNil(egressPromise)) {
            return
        }
        const pending = egressPromise
        egressPromise = null
        egressCacheKey = null
        const { data: handle, error } = await tryCatch(() => pending)
        if (!isNil(error) || isNil(handle)) {
            return
        }
        await handle.destroy()
        log.info({ boxId }, 'Egress network namespace destroyed')
    }

    function trackStart(sandbox: Sandbox): Sandbox {
        return {
            ...sandbox,
            start: (startOptions: SandboxStartOptions) => {
                const pending = sandbox.start(startOptions)
                currentStart = pending
                void pending.catch(() => undefined).finally(() => {
                    if (currentStart === pending) {
                        currentStart = null
                    }
                })
                return pending
            },
        }
    }

    return {
        async acquire(params: { log: ApLogger }): Promise<Sandbox> {
            if (canReuseSandbox(getSettings) && currentSandbox && currentSandbox.isReady()) {
                return currentSandbox
            }
            if (currentSandbox) {
                params.log.info('Sandbox not ready or not reusable, creating fresh one')
                const previous = currentSandbox
                currentSandbox = null
                const { error } = await tryCatch(() => previous.shutdown())
                if (error) {
                    params.log.error({ error }, 'Error shutting down previous sandbox')
                }
            }
            currentSandbox = trackStart(createSandboxForJob({
                ...params,
                boxId,
                reusable: canReuseSandbox(getSettings),
                basePath,
                getSettings,
                getEgress,
                egressNeedsRotation,
            }))
            return currentSandbox
        },
        async invalidate(log: ApLogger): Promise<void> {
            if (currentSandbox) {
                log.info('Invalidating sandbox')
                const sb = currentSandbox
                currentSandbox = null
                await sb.shutdown()
            }
        },
        async release(log: ApLogger): Promise<void> {
            if (!canReuseSandbox(getSettings)) {
                await this.invalidate(log)
            }
        },
        async shutdown(log: ApLogger): Promise<void> {
            const pendingStart = currentStart
            if (!isNil(pendingStart)) {
                await tryCatch(() => pendingStart)
            }
            await this.invalidate(log)
            await teardownEgress(log)
        },
        isEgressUnhealthy(): boolean {
            return consecutiveEgressFailures >= MAX_CONSECUTIVE_EGRESS_FAILURES
        },
        getActiveSandbox(): ActiveSandboxInfo | null {
            if (isNil(currentSandbox) || !currentSandbox.isReady()) {
                return null
            }
            const pid = currentSandbox.getPid()
            if (isNil(pid)) {
                return null
            }
            return {
                sandboxId: currentSandbox.id,
                boxId,
                pid,
                busy: currentSandbox.isBusy(),
            }
        },
    }
}

const MIN_EGRESS_ROTATION_INTERVAL_MS = 60_000

const MAX_CONSECUTIVE_EGRESS_FAILURES = 3

function normalizeAllowListKey(allowList: string[]): string {
    return [...allowList].map((entry) => entry.trim()).filter((entry) => entry !== '').sort().join(',')
}

function canReuseSandbox(getSettings: () => SandboxSettings): boolean {
    const settings = getSettings()
    if (!isNil(settings.REUSE_SANDBOX)) {
        return settings.REUSE_SANDBOX === 'true'
    }
    if (settings.ENVIRONMENT === ApEnvironment.DEVELOPMENT) {
        return true
    }
    const trustedModes = [ExecutionMode.SANDBOX_CODE_ONLY, ExecutionMode.UNSANDBOXED]
    if (trustedModes.includes(settings.EXECUTION_MODE as ExecutionMode)) {
        return true
    }
    return false
}

export type ActiveSandboxInfo = {
    sandboxId: string
    boxId: number
    pid: number
    busy: boolean
}

export type SandboxManager = {
    acquire(params: { log: ApLogger }): Promise<Sandbox>
    invalidate(log: ApLogger): Promise<void>
    release(log: ApLogger): Promise<void>
    shutdown(log: ApLogger): Promise<void>
    isEgressUnhealthy(): boolean
    getActiveSandbox(): ActiveSandboxInfo | null
}
