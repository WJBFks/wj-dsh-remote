/**
 * OpenCode usage-pill gate (adapter for dsh-opencode-go).
 *
 * dsh-opencode-go registers its composer usage pill into the host slot
 * `conversation.input.right` unconditionally, and wj-dsh-mobile registers its
 * compact replacement (`.wj-usage-pill`) into the same slot. Both render even
 * when the session's selected model is not an OpenCode model, so the composer
 * shows a quota pill for a provider the session is not using.
 *
 * This gate contributes a zero-size marker entry into that same slot. The
 * marker's effect reads the session's model selection through the host
 * `modelDirectories` service (the exact state the official pill renders from)
 * and flips a `data-wj-oc-gate` attribute on the slot's `[data-slot]` anchor;
 * a small stylesheet hides every OpenCode-pill element rendered inside THAT
 * composer instance only — other sessions' composers, the sidebar quota badge
 * (account-level, never session-gated) and the pill's body-portal popovers are
 * untouched.
 *
 * The gate never touches the pill components, their remote face, or their data
 * path: it only toggles visibility through a CSS seam, so it keeps working
 * across dsh-opencode-go upgrades as long as the pill renders inside the
 * composer slot anchor. When the host model-selection service is missing or a
 * session scope cannot be resolved, the gate stays inert (legacy behavior:
 * pill always visible).
 *
 * Provider matching is by family: the installed dsh-opencode-go registers
 * `opencode-go` (paid) and `opencode-free`; the pattern also admits a bare
 * `opencode` id should the family add one.
 */
import { useEffect, useRef } from 'react'

/** The composer slot both OpenCode pills render into. */
const GATED_SLOT = 'conversation.input.right'

/** OpenCode-family provider ids (opencode, opencode-go, opencode-free). */
const OPENCODE_PROVIDER = /^opencode(-|$)/

/** The gate marker entry id inside the gated slot. */
const GATE_ENTRY_ID = 'wj-opencode-pill-gate'

/** The visibility attribute toggled on the slot anchor element. */
const GATE_ATTRIBUTE = 'data-wj-oc-gate'

/** One shared stylesheet installed by this plugin. */
const GATE_STYLE_ID = 'wj-remote-opencode-gate-style'

/**
 * Hide rules scoped to a gated-off composer anchor. The first selector hits
 * the official trigger (its aria-label starts with the localized usageTitle,
 * which contains "OpenCode Go" in every shipped locale — the same anchor
 * wj-dsh-mobile's replacement pill uses); the second hits the mobile
 * replacement pill itself.
 */
const GATE_STYLE_CSS = `[${GATE_ATTRIBUTE}="off"] button[aria-label*="OpenCode Go"]:not(.wj-usage-pill),[${GATE_ATTRIBUTE}="off"] .wj-usage-pill{display:none!important}`

/** The model-directory store face this gate consumes. */
interface DirectoryStoreLike {
  getSnapshot(): { current: { provider?: string } | null; pending: { provider?: string } | null }
  subscribe(listener: () => void): () => void
}

/** The `ctx.modelDirectories` service face this gate consumes. */
interface ModelDirectoriesLike {
  directoryFor(sessionId: string): { store: DirectoryStoreLike }
}

/** The slot props the session-scoped composer slot supplies to every entry. */
interface GateProps {
  /** The session whose composer renders this slot instance. */
  sessionId?: string
  [prop: string]: unknown
}

/** Resolve the host model-selection service without making it an inject dependency. */
function modelDirectories(ctx: unknown): ModelDirectoriesLike | undefined {
  const get = (ctx as { get?: unknown }).get
  if (typeof get !== 'function') return undefined
  try {
    return (get as (name: string) => unknown).call(ctx, 'modelDirectories') as ModelDirectoriesLike | undefined
  } catch {
    return undefined
  }
}

/**
 * Install (once) the shared stylesheet carrying the hide rules.
 * @returns the remover.
 */
function ensureGateStyle(): () => void {
  const existing = document.getElementById(GATE_STYLE_ID)
  if (existing !== null) return () => existing.remove()
  const style = document.createElement('style')
  style.id = GATE_STYLE_ID
  style.dataset.plugin = 'wj-dsh-remote'
  style.textContent = GATE_STYLE_CSS
  document.head.appendChild(style)
  return () => style.remove()
}

/**
 * The gate entry component: invisible marker whose effect binds the composer
 * slot instance to the session's OpenCode selection.
 * @param ctx - the plugin's client context (provides the modelDirectories lookup).
 * @returns the marker element (never painted).
 */
function createGateComponent(ctx: unknown) {
  return function OpencodePillGate({ sessionId }: GateProps) {
    const marker = useRef<HTMLSpanElement>(null)
    useEffect(() => {
      if (sessionId === undefined) return undefined
      const resolver = modelDirectories(ctx)
      if (resolver === undefined || typeof resolver.directoryFor !== 'function') return undefined
      let store: DirectoryStoreLike
      try {
        store = resolver.directoryFor(sessionId).store
      } catch {
        // Unknown/unscoped session: leave the pill ungated (legacy behavior).
        return undefined
      }
      const sync = (): void => {
        const scope = marker.current?.closest<HTMLElement>(`[data-slot="${GATED_SLOT}"]`) ?? null
        if (scope === null) return
        const snapshot = store.getSnapshot()
        // `pending` is the just-submitted selection; prefer it so switching
        // models flips the pill in the same interaction.
        const provider = snapshot.pending?.provider ?? snapshot.current?.provider ?? ''
        scope.setAttribute(GATE_ATTRIBUTE, OPENCODE_PROVIDER.test(provider) ? 'on' : 'off')
      }
      // Capture the scope now: on unmount React detaches the ref before the
      // passive cleanup runs, and the whole slot anchor disappears with the
      // composer, so removing the attribute from the captured node (when it
      // somehow survived) is all the teardown that can ever be needed.
      const scope = marker.current?.closest<HTMLElement>(`[data-slot="${GATED_SLOT}"]`) ?? null
      const unsubscribe = store.subscribe(sync)
      sync()
      return () => {
        unsubscribe()
        scope?.removeAttribute(GATE_ATTRIBUTE)
      }
    }, [sessionId])
    return <span ref={marker} hidden style={{ display: 'none' }} />
  }
}

/**
 * Contribute the gate entry to the composer slot and install the hide rules.
 * The registration lives with the slot declaration (list slot: the entry sits
 * beside the shipped pills without disturbing them) and disappears when the
 * slot or the plugin unloads.
 * @param ctx - client root context (`slots` applied, `modelDirectories` resolved lazily).
 */
export function installOpencodePillGate(ctx: unknown): void {
  const slots = (ctx as { slots?: { inject?: unknown; register?: unknown } }).slots
  if (typeof slots?.inject !== 'function' || typeof slots.register !== 'function') return
  const effect = (ctx as { effect?: unknown }).effect
  if (typeof effect === 'function') {
    (effect as (fn: () => () => void, name: string) => unknown).call(ctx, () => ensureGateStyle(), 'wj-dsh-remote: opencode gate style')
  } else {
    ensureGateStyle()
  }
  const gate = createGateComponent(ctx)
  ;(slots.inject as (key: string, callback: () => () => void) => void)(GATED_SLOT, () => {
    let disposeEntry: (() => void) | undefined
    try {
      disposeEntry = (slots.register as (options: never, component: never) => () => void)({
        name: GATED_SLOT,
        id: GATE_ENTRY_ID,
        // First row: the gate should not shift the pills' visual order.
        order: -1e3,
      } as never, gate as never)
    } catch {
      // A refused registration leaves the pill always-visible, as before.
    }
    return () => {
      disposeEntry?.()
    }
  })
}
