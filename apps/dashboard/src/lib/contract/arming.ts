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

/** The part of a `keydown` that the rule reads. */
export interface KeyDownEvent extends InitiatingEvent {
  /** `KeyboardEvent.code`: the physical key, which identifies one press from `keydown` to `keyup`. */
  readonly code: string;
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
  /** The clock time of the last change, or null before the first publish. */
  readonly changed_at: number | null;
}

/** One `keydown`, `pointerdown` or click that begins an activation, as it was when it was noted. */
interface Initiator {
  readonly isTrusted: boolean;
  readonly timeStamp: number;
  readonly visible: boolean;
  /** The `timeStamp` was ahead of the clock (or not a number) when noted. */
  readonly ahead: boolean;
}

/** One press of an activation key, from its first `keydown`. */
interface KeyPress {
  readonly first: Initiator;
  /** A second `keydown` came before the `keyup` (auto-repeat, whatever `repeat` said), or the first one said `repeat`. */
  repeated: boolean;
  /** A trusted `detail === 0` click was already judged for this press (Enter clicks on `keydown`). */
  clicked: boolean;
  /** The `keyup` came (or the control lost focus), and the press waits for its click (Space clicks after `keyup`). */
  released: boolean;
}

/** The keys whose press clicks a button. Any other key (Shift, Tab, an arrow) is not an activation and is ignored. */
const ACTIVATION_KEYS: ReadonlySet<string> = new Set(['Enter', 'NumpadEnter', 'Space']);
/** The activation keys that click on `keydown`; `Space` clicks on `keyup`. */
const CLICKS_ON_KEYDOWN: ReadonlySet<string> = new Set(['Enter', 'NumpadEnter']);

const sameDigests = (a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>): boolean => {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && a[key] === b[key]);
};

const sameView = (a: BoundView, b: BoundView): boolean => a.revision === b.revision && a.pin_state === b.pin_state && sameDigests(a.digests, b.digests);

/** The arming state of one bound view. One instance per open card; create a new one when the card closes. */
export class Arming {
  private readonly now: () => number;
  private visible: boolean;
  private shown: BoundView | undefined;
  private fresh = false;
  private changedAt = Number.NEGATIVE_INFINITY;
  private dwell = 0;
  private since: number;
  private readonly keys = new Map<string, KeyPress>();
  /** Keys that were down when the control lost focus and whose trusted `keyup` has not been seen since. */
  private readonly blurred = new Set<string>();
  private pointer: Initiator | undefined;

  /** `visible` is required: a card is hidden until the caller says it is visible. Anything but `true` is hidden. */
  constructor(now: () => number, visible: boolean) {
    this.now = now;
    this.visible = visible === true;
    this.since = now();
  }

  /** Fold the time since the last transition into the dwell, if the view was counting. */
  private fold(): void {
    const at = this.now();
    if (this.counting()) this.dwell = Math.min(ARMING_DWELL_MS, this.dwell + Math.max(0, at - this.since));
    this.since = at;
  }

  private counting(): boolean {
    return this.shown !== undefined && this.fresh && this.visible;
  }

  /** Page Visibility or the card's IntersectionObserver: whether the open card is visible now. */
  setVisible(visible: boolean): void {
    this.fold();
    this.visible = visible;
  }

  /** A reset, link bump or an invalidate that concerns the view: disarmed until a fresh read is published. */
  disarm(): void {
    this.fold();
    this.fresh = false;
  }

  /**
   * Data was published for the view. `fresh` is true when it covers the last invalidate, reset and link bump.
   * A first or changed view restarts the dwell and moves the change time; the same view restores arming
   * (when fresh) and keeps the dwell and the change time, so no new activation is needed. A pending
   * `keydown` or `pointerdown` is kept: its `timeStamp` against the change time decides, so a key pressed
   * before a change and released after it produces no command.
   */
  publish(view: BoundView, fresh: boolean): Publication {
    this.fold();
    const kind: Publication = this.shown === undefined ? 'first' : sameView(this.shown, view) ? 'same' : 'changed';
    if (kind === 'same') {
      this.fresh ||= fresh;
    } else {
      this.shown = { revision: view.revision, pin_state: view.pin_state, digests: { ...view.digests } };
      this.fresh = fresh;
      this.changedAt = this.now();
      this.dwell = 0;
    }
    return kind;
  }

  private initiatorOf(event: InitiatingEvent): Initiator {
    return { isTrusted: event.isTrusted, timeStamp: event.timeStamp, visible: this.visible, ahead: !(event.timeStamp <= this.now()) };
  }

  /** A `keydown` on the control. Only a trusted activation key counts; a second `keydown` before its `keyup` is a repeat. */
  keydown(event: KeyDownEvent): void {
    if (!event.isTrusted || !ACTIVATION_KEYS.has(event.code)) return;
    const held = this.keys.get(event.code);
    // a key that was down at a blur and has not been seen to come up is still down: this keydown is an auto-repeat
    const stillDown = this.blurred.has(event.code);
    if (held !== undefined && !held.released) {
      held.repeated = true;
      return;
    }
    this.keys.set(event.code, { first: this.initiatorOf(event), repeated: event.repeat === true || stillDown, clicked: false, released: false });
  }

  /** A trusted `keyup` on the control. A press that already clicked ends here; any other waits for the click that follows it. */
  keyup(event: { readonly code: string; readonly isTrusted: boolean }): void {
    if (!event.isTrusted) return;
    this.blurred.delete(event.code);
    this.release(event.code);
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
    for (const [code, press] of this.keys) if (!press.released) this.blurred.add(code);
    for (const code of [...this.keys.keys()]) this.release(code);
    this.pointer = undefined;
  }

  state(): ArmingState {
    this.fold();
    const remaining = ARMING_DWELL_MS - this.dwell;
    return { armed: this.fresh && this.visible && remaining <= 0, fresh: this.fresh, dwell_ms: this.dwell, remaining_ms: Math.max(0, remaining), changed_at: this.shown === undefined ? null : this.changedAt };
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
    if (!(click.timeStamp <= this.now())) return { allow: false, reason: 'bad_timestamp' };
    if (this.shown === undefined) return { allow: false, reason: 'no_view' };
    const state = this.state();
    if (!state.fresh) return { allow: false, reason: 'disarmed' };
    if (!this.visible) return { allow: false, reason: 'hidden' };
    if (state.remaining_ms > 0) return { allow: false, reason: 'dwell' };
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
    const own: Initiator = { isTrusted: true, timeStamp: click.timeStamp, visible: this.visible, ahead: false };
    return [{ initiator: this.pointer ?? own, key: undefined }];
  }

  private refusal(initiator: Initiator, key: KeyPress | undefined): RefusalReason | undefined {
    if (!initiator.isTrusted) return 'initiator_untrusted';
    if (initiator.ahead) return 'bad_timestamp';
    if (!initiator.visible) return 'initiator_hidden';
    if (key !== undefined && (key.repeated || key.clicked)) return 'initiator_repeat';
    if (initiator.timeStamp <= this.changedAt) return 'initiator_before_change';
    return undefined;
  }

  /**
   * A trusted `detail === 0` click came while keys were held. A released press has had its click and is spent. A held
   * `Enter` has clicked (it clicks on `keydown`). A held `Space` has not: it clicks after its `keyup`, so this was
   * somebody else's click and the press stays as it was.
   */
  private settleKeys(): void {
    for (const [code, key] of [...this.keys]) {
      if (key.released) this.keys.delete(code);
      else if (CLICKS_ON_KEYDOWN.has(code)) key.clicked = true;
    }
  }
}
