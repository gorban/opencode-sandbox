// Re-arming of Approve and Resolve (walkthrough 4.3 "Seen, not rendered", DP-45, the Re-arm, Stale joins,
// Reset handling and `link` rows of 1.7).
//
// This module is the one home of the constants and of the rule. It is pure and framework-free: it reads no
// DOM, no timer and no global. The caller injects a monotonic clock (milliseconds, the same time base as
// `event.timeStamp`, which is `performance.now()` in a browser) and reports visibility changes. The
// foundation lane wires the DOM events and the read cycle to it later; the UI SDK confirmation modal imports
// `ARMING_DWELL_MS` and never re-arms (a target change cancels it).
//
// What it decides. A bound view (`approval.get`, `inbox.get`) is armed, so that a press may fire Approve or
// Resolve, only when all of these hold:
//   - the view is fresh: the displayed data covers every invalidate, reset and link bump so far (`disarm`
//     clears it, a fresh `publish` sets it);
//   - the card has been visible for `ARMING_DWELL_MS` since the last change, counted only while the view is
//     fresh and visible (a hidden period counts for nothing);
//   - the press is a trusted activation (`isTrusted === true`) whose initiating `keydown` or `pointerdown`
//     is itself trusted, came strictly after the last change and while visible.
// Keyboard clicks. Browsers click `Enter` and `NumpadEnter` on `keydown` (and on every auto-repeat) and `Space` on
// `keyup`, so a `Space` press waits for its click after its `keyup` and a click that arrives while it is still down
// is not its click. A `detail === 0` click is judged against the activation keys (`code`) held or just released on
// the control, by the first `keydown` of each press: a second `keydown` of a key that was not released is an
// auto-repeat whether or not it reports `repeat`, and an `Enter` that already clicked clicks no more. Other keys
// (Shift, Tab) never touch it, and only trusted `keydown` and `keyup` events are read. A trusted `detail === 0`
// click settles the presses it came from: it marks a held `Enter` as clicked, drops a `Space` (or any press) that
// was already released, and leaves a held `Space` alone. An untrusted click, a pointer click and a click refused
// for the dwell never touch a key press, so Space pressed before a change and released after it produces no
// command however the stale press is poked, and no ordering of clicks and keys turns a press from before the
// change into an allowed click: every held or released press is judged on its first `keydown`. `blur` treats every
// held key as released, because its `keyup` will go elsewhere, and keeps an unclicked press for its click; a key
// that was down at the blur stays "down" until its trusted `keyup` is seen, so an auto-repeat after a refocus is a
// repeat even where the browser leaves `repeat` false. The caller must therefore listen for `keyup` on `window`
// (or `document`), not only on the control, so that a release after the blur is still seen and the next real
// press of that key is not refused. With
// no key entry, a pointer click needs its `pointerdown`, and a `detail === 0` click with no key held and no
// `pointerdown` is an assistive-technology click whose own `timeStamp` is the initiating event. A `pointerdown`
// serves the next click that uses it, allowed or refused, so a stale one cannot refuse assistive-technology
// clicks for good.
// Armed before it begins (a DEVIATION from the DP-45 wording, for the DP-45 owners to confirm). DP-45 asks only
// that the initiating event came after the change. Here the press must also have begun while the view was armed
// (fresh, visible, the dwell met), judged on the event's own `timeStamp` at or after the moment of arming, not
// on when it was handled: a `keydown` or `pointerdown` stamped during the dwell is refused when its click arrives
// after it, even if a blocked main thread handled it after the dwell, so a press started 10 ms after a change, aimed at the old content, cannot fire when the dwell
// ends; the operator starts a new press. An assistive-technology click is judged on its own `timeStamp`, which
// must be at or after the moment the view became armed. A press that began while armed stays valid across a
// disarm and a fresh read of the same value (restore without a new activation).
// Keys are known by `code`, and by `key` where `code` is empty or `Unidentified`; `key` `Enter` or ` ` marks an
// activation key whatever its `code`. A trusted `keydown` that names nothing (no `code`, and a `key` that is empty or
// `Unidentified`) could be any key, so it is tracked as one nameless press, judged like an Enter that clicks on `keydown`:
// while it is held an assistive-technology click is judged against it and cannot take the AT path, and a repeat of it is
// refused. A `keyup` with no `code`, and blur, end it; a named `keyup` does not, because it names some other key. A
// device that pairs nameless keydowns with named keyups strands the press until a blur or a nameless `keyup`, and
// clicks in the meantime are refused (fail closed). A `keyup` ends its own `code`, and the presses tracked by `key` (their
// `keydown` had no `code`) that its `key` stands for; it never ends a different named key, so a NumpadEnter tap or a
// remapped key does not release a held Enter. A `keyup` with no `code` can only be matched by its `key` and ends
// every press that `key` stands for; that is how a mismatch recovers, and the accepted residual is a second device
// sending code-less Enter keyups while a physical Enter is held on a platform that sets no `repeat`. A change
// published on a bad clock reading is dated by the first good reading after it, and until then, or while the
// arming moment is undated, `state().armed` is false. A known residual of the assistive-technology path, by the spec: repeating
// `detail === 0` clicks with no key event at all (a script-free assistive technology that clicks in a loop) are
// allowed from the moment the view is armed, each on its own `timeStamp` at or after arming.
// Time base. Every `timeStamp` is in the clock's base, and one that is ahead of `now()` (or not a number) is
// refused, so a caller on the wrong base (epoch milliseconds against `performance.now()`) cannot be early.
// A change is a different revision, `pin_state` or covering digest (for Tier B, any one of `content_digest`
// and `review_pin_v2_sha256`). The first view shown counts as a change, so the first press also waits for
// the dwell. A fresh read with the same revision, `pin_state` and covering digests restores arming without
// a new activation and keeps the accumulated dwell; a changed value restarts the dwell and moves the change
// time, also when the view was already disarmed, so a fresh read alone never restores arming over a changed
// value. The dwell is frozen, not counted, while the view is disarmed (a stricter reading of "kept").
//
// The host binding check (revision, digest, card digest) still refuses a command on a stale card: nothing
// here is authority, it only decides when the control is offered and a press is accepted.

/** The visible-time dwell before Approve or Resolve may be pressed after a change (DP-45). One home. */
export const ARMING_DWELL_MS = 750;

/** What a bound view is armed against: the values whose change needs the re-arm. */
export interface BoundView {
  readonly revision: number;
  /** Tier B only (`normal`, `anomaly`, `closed`); absent on Tier A. */
  readonly pin_state?: string | undefined;
  /** Each covering digest the view has, by field name (`digest`; `content_digest` and `review_pin_v2_sha256`). */
  readonly digests: Readonly<Record<string, string>>;
}

/** The part of a `pointerdown` that the rule reads. `timeStamp` is in the clock's time base. */
export interface InitiatingEvent {
  readonly isTrusted: boolean;
  readonly timeStamp: number;
}

/** The part of a `keyup` that the rule reads. */
export interface KeyUpEvent {
  readonly isTrusted: boolean;
  /** `KeyboardEvent.code`: the physical key, which identifies one press from `keydown` to `keyup`. It can be empty or `Unidentified`. */
  readonly code: string;
  /** `KeyboardEvent.key`: names the press when `code` does not (`Enter`, ` `). */
  readonly key: string;
}

/** The part of a `keydown` that the rule reads. */
export interface KeyDownEvent extends InitiatingEvent, Omit<KeyUpEvent, 'isTrusted'> {
  readonly repeat?: boolean | undefined;
}

/** The part of a `click` that the rule reads. */
export interface ClickEvent {
  readonly isTrusted: boolean;
  readonly timeStamp: number;
  /** 0 for a keyboard or assistive-technology click, 1 or more for a pointer click. */
  readonly detail: number;
}

export type RefusalReason =
  | 'no_view' // nothing has been published
  | 'untrusted' // the click is not trusted: `element.click()` and `dispatchEvent` never arm or fire
  | 'bad_timestamp' // a click or initiator `timeStamp` ahead of the clock, or not a number: the time bases differ
  | 'disarmed' // an invalidate, reset or link bump has no fresh read behind it yet
  | 'hidden' // the card is not visible now
  | 'dwell' // less than ARMING_DWELL_MS of visible time since the change
  | 'no_initiator' // a pointer click with no `pointerdown`
  | 'initiator_untrusted'
  | 'initiator_hidden' // the initiating event came while the card was hidden
  | 'initiator_before_arming' // began while the view was not armed (the dwell was still running, or it was hidden or disarmed)
  | 'initiator_before_change' // not strictly after the change
  | 'initiator_repeat'; // a held key

export type Decision = { readonly allow: true } | { readonly allow: false; readonly reason: RefusalReason };

/** How a `publish` compared with the view that was already shown. */
export type Publication = 'first' | 'same' | 'changed';

export interface ArmingState {
  /** True when a press with a valid initiator would be accepted now: the control may be enabled. */
  readonly armed: boolean;
  /** True when the view is fresh (no uncovered invalidate, reset or link bump). */
  readonly fresh: boolean;
  /** Visible, fresh milliseconds since the last change, capped at the dwell. */
  readonly dwell_ms: number;
  /** Milliseconds of visible, fresh time still needed; 0 when the dwell is met. */
  readonly remaining_ms: number;
  /** The clock time of the last change, or null before the first publish or while a bad clock reading leaves it undated. */
  readonly changed_at: number | null;
}

/** One `keydown`, `pointerdown` or click that begins an activation, as it was when it was noted. */
interface Initiator {
  readonly isTrusted: boolean;
  readonly timeStamp: number;
  readonly visible: boolean;
  /** The `timeStamp` was ahead of the clock (or not a number) when noted. */
  readonly ahead: boolean;
  /** The event's own `timeStamp` is at or after the moment the view became armed, and the view was still armed when it was noted. */
  readonly armed: boolean;
}

/** One press of an activation key, from its first `keydown`. */
interface KeyPress {
  readonly first: Initiator;
  /** Enter clicks on `keydown`; Space clicks after its `keyup`. */
  readonly clicksOnKeydown: boolean;
  /** Tracked under the press its `key` names, because its `keydown` `code` was empty or `Unidentified`. */
  readonly byKey: boolean;
  /** A second `keydown` came before the `keyup` (auto-repeat, whatever `repeat` said), or the first one said `repeat`. */
  repeated: boolean;
  /** A trusted `detail === 0` click was already judged for this press (Enter clicks on `keydown`). */
  clicked: boolean;
  /** The `keyup` came (or the control lost focus), and the press waits for its click (Space clicks after `keyup`). */
  released: boolean;
}

/** The keys (by `code`) whose press clicks a button. Any other key (Shift, Tab, an arrow) is not an activation and is ignored. */
const ACTIVATION_CODES: ReadonlySet<string> = new Set(['Enter', 'NumpadEnter', 'Space']);
/** The activation keys that click on `keydown`; `Space` clicks on `keyup`. */
const CLICKS_ON_KEYDOWN: ReadonlySet<string> = new Set(['Enter', 'NumpadEnter']);

/** A `code` that names no key, as some keyboards, remote desktops and input methods send it. */
const unnamed = (code: string): boolean => code === '' || code === 'Unidentified';
/** The press ids that an activation `key` can stand for: ` ` is the `Space` press, `Enter` is `Enter` or `NumpadEnter`. */
const KEY_IDS: ReadonlyMap<string, readonly string[]> = new Map([[' ', ['Space']], ['Enter', ['Enter', 'NumpadEnter']]]);
/** What a press is tracked under: its `code`, or the press its `key` names (`Space`, `Enter`) when `code` names nothing. */
const pressId = (event: { readonly code: string; readonly key: string }): string => (unnamed(event.code) ? (KEY_IDS.get(event.key)?.[0] ?? NAMELESS_ID) : event.code);
/** A key that names nothing at all: no `code` and no `key`. It could be any key, so it is tracked as a press of its own. */
const nameless = (event: { readonly code: string; readonly key: string }): boolean => unnamed(event.code) && (event.key === '' || event.key === 'Unidentified');
/** The press id of a nameless key. */
const NAMELESS_ID = '(nameless)';
/** An activation key by `code`, or by `key` whatever its `code` says, or a key that names nothing (it might be one). */
const isActivation = (event: { readonly code: string; readonly key: string }): boolean => ACTIVATION_CODES.has(event.code) || event.key === 'Enter' || event.key === ' ' || nameless(event);
/** Enter clicks on `keydown`; a nameless key is assumed to, which is the stricter reading (it clicks again on every repeat). */
const clicksOnKeydown = (event: { readonly code: string; readonly key: string }): boolean => CLICKS_ON_KEYDOWN.has(event.code) || event.key === 'Enter' || nameless(event);

/**
 * Comparisons that stay false-safe for NaN: `notAtMost(a, b)` is true unless `a <= b`, and `notAbove(a, b)` is true unless
 * `a > b`, so a NaN on either side is always "not", where a plain `a > b` or `a <= b` would let it through. Written out
 * so that the NaN case is explicit and cannot be lost by rewriting a negated comparison. Exported for the spec, which
 * pins their truth table; they are not part of the module's interface.
 */
export const notAtMost = (a: number, b: number): boolean => Number.isNaN(a) || Number.isNaN(b) || a > b;
export const notAbove = (a: number, b: number): boolean => Number.isNaN(a) || Number.isNaN(b) || a <= b;

const sameDigests = (a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>): boolean => {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && a[key] === b[key]);
};

const sameView = (a: BoundView, b: BoundView): boolean => a.revision === b.revision && a.pin_state === b.pin_state && sameDigests(a.digests, b.digests);

const publicationOf = (shown: BoundView | undefined, view: BoundView): Publication => {
  if (shown === undefined) return 'first';
  return sameView(shown, view) ? 'same' : 'changed';
};

/** The arming state of one bound view. One instance per open card; create a new one when the card closes. */
export class Arming {
  private readonly now: () => number;
  private visible: boolean;
  private shown: BoundView | undefined;
  private fresh = false;
  private changedAt = Number.NEGATIVE_INFINITY;
  private dwell = 0;
  private since: number;
  /** The clock time at which the view last became armed, or Infinity while it is not armed. */
  private armedSince = Number.POSITIVE_INFINITY;
  private readonly keys = new Map<string, KeyPress>();
  /** Keys that were down when the control lost focus and whose trusted `keyup` has not been seen since. */
  private readonly blurred = new Map<string, boolean>(); // press id -> tracked by `key`
  /** A change was published on a bad clock reading: its time is the first good reading after it. */
  private changePending = false;
  private pointer: Initiator | undefined;

  /** `visible` is required: a card is hidden until the caller says it is visible. Anything but `true` is hidden. */
  constructor(now: () => number, visible: boolean) {
    this.now = now;
    this.visible = visible === true;
    this.since = now();
  }

  /**
   * Fold the time since the last transition into the dwell, if the view was counting. A clock reading that is not a
   * finite number counts for nothing and moves nothing, and a reading behind the last one adds nothing and leaves
   * `since` where it was, so a clock that steps back and forward again cannot count the same time twice. Returns false
   * when the reading was bad.
   */
  private fold(): boolean {
    const at = this.now();
    if (!Number.isFinite(at)) return false;
    if (this.changePending) {
      // the first good reading after a change that was published on a bad one dates it, and nothing before it is counted:
      // the change happened somewhere in the gap, and the dwell is time seen after it
      this.changedAt = at;
      this.changePending = false;
      this.since = at;
      return true;
    }
    const elapsed = at - this.since; // NaN when `since` was a bad reading: nothing is counted until a good one
    if (this.counting() && elapsed > 0) {
      const before = this.dwell;
      this.dwell = Math.min(ARMING_DWELL_MS, before + elapsed);
      if (before < ARMING_DWELL_MS && this.dwell >= ARMING_DWELL_MS) this.armedSince = this.since + (ARMING_DWELL_MS - before);
    }
    if (notAtMost(at, this.since)) this.since = at;
    this.mark(at); // a card left undated by a bad reading is dated by the next good one
    return true;
  }

  /**
   * `fold` at a transition (visibility, disarm, publish). A bad reading here leaves the moment of the transition
   * unknown, so `since` becomes unknown too and the next good reading counts nothing for the gap: a hidden or
   * disarmed period whose start and end were both read on bad readings is not counted as dwell.
   */
  private transition(): void {
    if (!this.fold()) this.since = Number.NaN;
  }

  /**
   * After a change of freshness, visibility or the dwell, and after every good reading: the view is armed from now,
   * or from the moment the dwell ran out, or not at all.
   */
  private mark(at: number = this.now()): void {
    if (!(this.counting() && this.dwell >= ARMING_DWELL_MS)) {
      this.armedSince = Number.POSITIVE_INFINITY;
    } else if (this.armedSince === Number.POSITIVE_INFINITY && Number.isFinite(at)) {
      this.armedSince = at; // a bad reading leaves it not armed, and the next good reading dates it
    }
  }

  private counting(): boolean {
    return this.shown !== undefined && this.fresh && this.visible;
  }

  /** Page Visibility or the card's IntersectionObserver: whether the open card is visible now. */
  setVisible(visible: boolean): void {
    this.transition();
    this.visible = visible === true; // as in the constructor: anything but `true` is hidden
    this.mark();
  }

  /** A reset, link bump or an invalidate that concerns the view: disarmed until a fresh read is published. */
  disarm(): void {
    this.transition();
    this.fresh = false;
    this.mark();
  }

  /**
   * Data was published for the view. `fresh` is true when it covers the last invalidate, reset and link bump.
   * A first or changed view restarts the dwell and moves the change time; the same view restores arming
   * (when fresh) and keeps the dwell and the change time, so no new activation is needed. A pending
   * `keydown` or `pointerdown` is kept: its `timeStamp` against the change time decides, so a key pressed
   * before a change and released after it produces no command.
   */
  publish(view: BoundView, fresh: boolean): Publication {
    this.transition();
    const kind = publicationOf(this.shown, view);
    if (kind === 'same') {
      this.fresh ||= fresh;
    } else {
      this.shown = { revision: view.revision, pin_state: view.pin_state, digests: { ...view.digests } };
      this.fresh = fresh;
      const at = this.now();
      this.changedAt = Number.isFinite(at) ? at : Number.POSITIVE_INFINITY; // a bad reading refuses every press until a good one
      this.changePending = !Number.isFinite(at); // and then the change is dated by that first good reading
      this.dwell = 0;
    }
    this.mark();
    return kind;
  }

  private initiatorOf(event: InitiatingEvent): Initiator {
    this.fold();
    return { isTrusted: event.isTrusted, timeStamp: event.timeStamp, visible: this.visible, ahead: notAtMost(event.timeStamp, this.now()), armed: this.armedSince !== Number.POSITIVE_INFINITY && event.timeStamp >= this.armedSince };
  }

  /** A `keydown` on the control. Only a trusted activation key counts; a second `keydown` before its `keyup` is a repeat. */
  keydown(event: KeyDownEvent): void {
    if (!event.isTrusted || !isActivation(event)) return;
    const id = pressId(event);
    const held = this.keys.get(id);
    // a key that was down at a blur and has not been seen to come up is still down: this keydown is an auto-repeat
    const stillDown = this.blurred.has(id);
    if (held !== undefined && !held.released) {
      held.repeated = true;
      return;
    }
    this.keys.set(id, { first: this.initiatorOf(event), clicksOnKeydown: clicksOnKeydown(event), byKey: unnamed(event.code), repeated: event.repeat === true || stillDown, clicked: false, released: false });
  }

  /** A trusted `keyup` on the control. A press that already clicked ends here; any other waits for the click that follows it. */
  keyup(event: KeyUpEvent): void {
    if (!event.isTrusted) return;
    for (const id of this.releasedBy(event)) {
      this.blurred.delete(id);
      this.release(id);
    }
  }

  /**
   * The press ids that a `keyup` ends. A keyup that names a key ends that key, and the presses tracked by `key`
   * (their `keydown` had no `code`) that its `key` stands for, so a mismatch recovers; it never ends a different
   * named key, so a NumpadEnter tap or a remapped key does not release a held Enter. A keyup that names no key can
   * only be matched by its `key`, and ends every press that `key` stands for and a nameless press.
   */
  private releasedBy(event: { readonly code: string; readonly key: string }): string[] {
    const stands = KEY_IDS.get(event.key) ?? [];
    if (unnamed(event.code)) return [...stands, NAMELESS_ID]; // a keyup that names no key may be the end of a nameless press
    return [event.code, ...stands.filter((id) => this.keys.get(id)?.byKey === true || this.blurred.get(id) === true)];
  }

  private release(code: string): void {
    const held = this.keys.get(code);
    if (held === undefined) return;
    if (held.clicked) this.keys.delete(code);
    else held.released = true;
  }

  /** A `pointerdown` on the control. It serves the next allowed pointer or detail-0 click, and a newer one replaces it. */
  pointerdown(event: InitiatingEvent): void {
    this.pointer = this.initiatorOf(event);
  }

  /**
   * The control lost focus. A key still down may be released somewhere else, so its `keyup` may never come: every
   * press counts as released from here, and is kept until its click, so blur cannot wipe a stale press. Each key
   * that was down is also remembered as still down until its trusted `keyup` is seen, so that its next `keydown`
   * (an auto-repeat after a refocus, whether or not the browser sets `repeat`) is a repeat and never a fresh
   * press; a genuine re-press costs one refusal if no `keyup` was seen in between. A pointer press is dropped.
   */
  blur(): void {
    for (const [code, press] of this.keys) if (!press.released) this.blurred.set(code, press.byKey);
    for (const code of this.keys.keys()) this.release(code); // release only deletes, which a Map iteration allows
    this.pointer = undefined;
  }

  state(): ArmingState {
    this.fold();
    const remaining = ARMING_DWELL_MS - this.dwell;
    // a card stranded by a bad clock reading (no change time, no arming moment) never looks enabled
    const dated = Number.isFinite(this.changedAt) && Number.isFinite(this.armedSince);
    return { armed: this.fresh && this.visible && remaining <= 0 && dated, fresh: this.fresh, dwell_ms: this.dwell, remaining_ms: Math.max(0, remaining), changed_at: Number.isFinite(this.changedAt) ? this.changedAt : null };
  }

  /**
   * Judge one `click` on Approve or Resolve. Allowed means the control may send its command; the host binding
   * check still decides whether the command is accepted. Only a trusted `detail === 0` click settles the
   * key presses (see `settleKeys`), and a click that does not come from a key spends the pointer press, whatever
   * the outcome. An untrusted click, a pointer click and every refusal leave a held `Space` alone.
   */
  activate(click: ClickEvent): Decision {
    if (!click.isTrusted) return { allow: false, reason: 'untrusted' };
    const keyClick = click.detail === 0 && this.keys.size > 0;
    const decision = this.judge(click);
    if (keyClick) this.settleKeys();
    if (!keyClick || decision.allow) this.pointer = undefined; // a pointer click (or one with no key held) spends its pointerdown
    return decision;
  }

  private judge(click: ClickEvent): Decision {
    if (notAtMost(click.timeStamp, this.now())) return { allow: false, reason: 'bad_timestamp' };
    if (this.shown === undefined) return { allow: false, reason: 'no_view' };
    const state = this.state();
    if (!state.fresh) return { allow: false, reason: 'disarmed' };
    if (!this.visible) return { allow: false, reason: 'hidden' };
    if (!state.armed) return { allow: false, reason: 'dwell' }; // fresh and visible here, so: the dwell is not met, or no moment dates the arming
    const presses = this.pressesOf(click);
    if (presses.length === 0) return { allow: false, reason: 'no_initiator' };
    for (const press of presses) {
      const reason = this.refusal(press.initiator, press.key);
      if (reason !== undefined) return { allow: false, reason };
    }
    return { allow: true };
  }

  /**
   * What began this click, in order of precedence: every activation key held or just released (a stale key is never
   * overruled by a newer pointer press), else a pointer press, else the click itself when it is `detail === 0`
   * (assistive technology). A pointer click with no `pointerdown` has none.
   */
  private pressesOf(click: ClickEvent): { initiator: Initiator; key: KeyPress | undefined }[] {
    if (click.detail !== 0) return this.pointer === undefined ? [] : [{ initiator: this.pointer, key: undefined }];
    if (this.keys.size > 0) return [...this.keys.values()].map((key) => ({ initiator: key.first, key }));
    const own: Initiator = { isTrusted: true, timeStamp: click.timeStamp, visible: this.visible, ahead: false, armed: click.timeStamp >= this.armedSince };
    return [{ initiator: this.pointer ?? own, key: undefined }];
  }

  private refusal(initiator: Initiator, key: KeyPress | undefined): RefusalReason | undefined {
    if (!initiator.isTrusted) return 'initiator_untrusted';
    if (initiator.ahead) return 'bad_timestamp';
    if (!initiator.visible) return 'initiator_hidden';
    if (key !== undefined && (key.repeated || key.clicked)) return 'initiator_repeat';
    if (notAbove(initiator.timeStamp, this.changedAt)) return 'initiator_before_change';
    if (!initiator.armed) return 'initiator_before_arming';
    return undefined;
  }

  /**
   * A trusted `detail === 0` click came while keys were held. A released press has had its click and is spent. A held
   * `Enter` has clicked (it clicks on `keydown`). A held `Space` has not: it clicks after its `keyup`, so this was
   * somebody else's click and the press stays as it was.
   */
  private settleKeys(): void {
    for (const [code, key] of this.keys) { // only deletes the current entry, which a Map iteration allows
      if (key.released) this.keys.delete(code);
      else if (key.clicksOnKeydown) key.clicked = true;
    }
  }
}
