import { describe, expect, it } from 'vitest';
import { ARMING_DWELL_MS, Arming, notAbove, notAtMost, type BoundView, type ClickEvent, type Decision, type InitiatingEvent, type KeyDownEvent, type KeyUpEvent } from './arming';

/** A controlled clock and one card. Every time here is in milliseconds of the same time base as `event.timeStamp`. */
function card(visible = true) {
  let t = 1000;
  const arming = new Arming(() => t, visible);
  return {
    arming,
    at: () => t,
    advance(ms: number) { t += ms; },
  };
}

const tierA = (revision = 1, digest = 'd1'): BoundView => ({ revision, digests: { digest } });
const tierB = (revision = 1, content = 'c1', pin = 'p1', pin_state = 'normal'): BoundView => ({ revision, pin_state, digests: { content_digest: content, review_pin_v2_sha256: pin } });
/** `KeyboardEvent.key` of a key by `code`, as a browser reports it. */
const keyOf = (code: string): string => (code === 'Space' ? ' ' : code === 'NumpadEnter' ? 'Enter' : code);
const key = (timeStamp: number, o: Partial<KeyDownEvent> = {}): KeyDownEvent => ({ isTrusted: true, timeStamp, code: 'Space', key: keyOf(o.code ?? 'Space'), repeat: false, ...o });
const up = (code: string, isTrusted = true, o: Partial<KeyUpEvent> = {}): KeyUpEvent => ({ code, key: keyOf(code), isTrusted, ...o });
const pointer = (timeStamp: number, o: Partial<InitiatingEvent> = {}): InitiatingEvent => ({ isTrusted: true, timeStamp, ...o });
const click = (timeStamp: number, detail: number, o: Partial<ClickEvent> = {}): ClickEvent => ({ isTrusted: true, timeStamp, detail, ...o });
/** A whole press of a key: `keydown`, then `keyup` (a Space click follows the `keyup`). */
const tap = (arming: Arming, down: number, o: Partial<KeyDownEvent> = {}): void => {
  arming.keydown(key(down, o));
  arming.keyup(up(o.code ?? 'Space', true));
};
const refused = (d: Decision): string => (d.allow ? 'allowed' : d.reason);

/** An armed Tier A card: published and fresh, the dwell met (armed from 1750), `down` a stamp just after arming, now 1770. */
function armed(view: BoundView = tierA()) {
  const c = card();
  c.arming.publish(view, true);
  const before = c.at() - 90; // before the change
  c.advance(ARMING_DWELL_MS + 10);
  const down = c.at();
  c.advance(10);
  return { ...c, down, before, view };
}
/** One pointer press and release at the current time, after `pointerdown` at `down`. */
const press = (a: ReturnType<typeof armed>, down = a.down) => {
  a.arming.pointerdown(pointer(down));
  return a.arming.activate(click(a.at(), 1));
};

describe('the constant', () => {
  it('is 750 ms, the only home of the dwell', () => {
    expect(ARMING_DWELL_MS).toBe(750);
  });
});

describe('the NaN-safe comparisons', () => {
  const values = [Number.NaN, Number.NEGATIVE_INFINITY, -1, 0, 1, Number.POSITIVE_INFINITY];

  it('notAtMost(a, b) is true exactly when a <= b does not hold, so NaN on either side is true', () => {
    for (const a of values) for (const b of values) expect(notAtMost(a, b), `${a} ${b}`).toBe((a <= b) === false);
  });

  it('notAbove(a, b) is true exactly when a > b does not hold, so NaN on either side is true', () => {
    for (const a of values) for (const b of values) expect(notAbove(a, b), `${a} ${b}`).toBe((a > b) === false);
  });
});

describe('the dwell', () => {
  it('needs exactly 750 ms of visible time since the first view: 749 ms is refused, 750 ms is allowed', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    c.advance(1);
    c.arming.pointerdown(pointer(c.at()));
    c.advance(ARMING_DWELL_MS - 2);
    expect(c.arming.state()).toMatchObject({ armed: false, dwell_ms: 749, remaining_ms: 1 });
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
    c.arming.pointerdown(pointer(c.at()));
    c.advance(1);
    expect(c.arming.state()).toMatchObject({ armed: true, dwell_ms: 750, remaining_ms: 0 });
    c.arming.pointerdown(pointer(c.at() - 1)); // stamped just before arming: begun during the dwell
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_arming');
    c.arming.pointerdown(pointer(c.at()));
    expect(c.arming.activate(click(c.at(), 1))).toEqual({ allow: true });
  });

  it('does not count a hidden period: 500 ms visible, a long hide, then 249 ms is 749 ms, and one more ms is 750 ms', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    c.advance(500);
    c.arming.setVisible(false);
    c.advance(60_000);
    expect(c.arming.state()).toMatchObject({ armed: false, dwell_ms: 500 });
    c.arming.setVisible(true);
    c.advance(249);
    expect(c.arming.state()).toMatchObject({ armed: false, dwell_ms: 749 });
    c.arming.pointerdown(pointer(c.at()));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
    c.advance(1);
    expect(c.arming.state()).toMatchObject({ armed: true, dwell_ms: 750 });
  });

  it('refuses a press while the card is hidden, even with the dwell met, and arms again when it shows', () => {
    const a = armed();
    a.arming.setVisible(false);
    a.arming.pointerdown(pointer(a.at()));
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('hidden');
    expect(a.arming.state().armed).toBe(false);
    a.arming.setVisible(true);
    expect(a.arming.state().armed).toBe(true);
  });

  it('starts hidden when told so, and counts nothing until the card is visible', () => {
    const c = card(false);
    c.arming.publish(tierA(), true);
    c.advance(5_000);
    expect(c.arming.state().dwell_ms).toBe(0);
    c.arming.setVisible(true);
    c.advance(ARMING_DWELL_MS);
    expect(c.arming.state().armed).toBe(true);
  });

  it('caps the dwell at the constant and ignores a clock that goes backwards', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    c.advance(10 * ARMING_DWELL_MS);
    expect(c.arming.state().dwell_ms).toBe(ARMING_DWELL_MS);
    const back = card();
    back.arming.publish(tierA(), true);
    back.advance(100);
    expect(back.arming.state().dwell_ms).toBe(100);
    back.advance(-50);
    expect(back.arming.state().dwell_ms).toBe(100);
    back.advance(50); // back at the reading it had: the 50 ms between were already counted
    expect(back.arming.state().dwell_ms).toBe(100); // not 150
    back.advance(10);
    expect(back.arming.state().dwell_ms).toBe(110);
  });

  describe('a bad clock reading counts for nothing and never arms (S-P3-1)', () => {
    /** A clock that reads `t`, except that the call numbered `bad` (counted from `from()`) reads `value`. */
    function glitchy(value: number) {
      let t = 1000;
      let calls = 0;
      let bad = -1;
      const arming = new Arming(() => (calls++ === bad ? value : t), true);
      return { arming, advance: (ms: number) => { t += ms; }, at: () => t, glitchOnCall: (n: number) => { calls = 0; bad = n; } };
    }

    for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      it(`one reading of ${value} during a click does not fabricate dwell or let it through`, () => {
        const g = glitchy(value);
        g.arming.publish(tierA(), true);
        g.advance(100);
        g.arming.pointerdown(pointer(g.at()));
        g.glitchOnCall(1); // activate: the timestamp check reads the clock (call 0), then judge folds it (call 1)
        expect(refused(g.arming.activate(click(g.at(), 1)))).toBe('dwell');
        expect(g.arming.state().dwell_ms).toBe(100);
        g.advance(ARMING_DWELL_MS - 100);
        expect(g.arming.state().armed).toBe(true); // the real clock still gets there
      });

      it(`one reading of ${value} in a fold counts nothing and moves nothing`, () => {
        const g = glitchy(value);
        g.arming.publish(tierA(), true);
        g.advance(300);
        g.glitchOnCall(0);
        expect(g.arming.state().dwell_ms).toBe(0); // the bad reading: nothing counted
        expect(g.arming.state().dwell_ms).toBe(300); // the next good one counts all of it
        g.glitchOnCall(0);
        g.arming.setVisible(false);
        g.advance(50);
        g.arming.setVisible(true);
        expect(g.arming.state().dwell_ms).toBe(300);
      });
    }

    describe('a hidden or disarmed period read on bad readings at both ends is not counted as dwell', () => {
      /** A published card with 10 ms of dwell counted, and a clock that can be made to read NaN. */
      function tenMs() {
        let t = 1000;
        let bad = false;
        const arming = new Arming(() => (bad ? Number.NaN : t), true);
        arming.publish(tierA(), true);
        t += 10;
        expect(arming.state().dwell_ms).toBe(10);
        return { arming, at: () => t, advance: (ms: number) => { t += ms; }, setBad: (b: boolean) => { bad = b; } };
      }

      it('hidden and shown again on bad readings, 10 s apart, then a good reading 1 ms later', () => {
        const c = tenMs();
        c.setBad(true);
        c.arming.setVisible(false);
        c.advance(10_000);
        c.arming.setVisible(true);
        c.setBad(false);
        c.advance(1);
        c.arming.pointerdown(pointer(c.at()));
        expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
        expect(c.arming.state()).toMatchObject({ armed: false, dwell_ms: 10 }); // the gap counted nothing
        c.advance(100);
        expect(c.arming.state().dwell_ms).toBe(110); // and the dwell restarts from the good reading
        c.advance(ARMING_DWELL_MS);
        expect(c.arming.state().armed).toBe(true);
      });

      it('disarmed and restored by a publish of the same value on bad readings, then a good reading 1 ms later', () => {
        const c = tenMs();
        c.setBad(true);
        c.arming.disarm();
        c.advance(10_000);
        c.arming.publish(tierA(), true);
        c.setBad(false);
        c.advance(1);
        c.arming.pointerdown(pointer(c.at()));
        expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
        expect(c.arming.state()).toMatchObject({ armed: false, dwell_ms: 10 });
        c.advance(100);
        expect(c.arming.state().dwell_ms).toBe(110);
      });

      it('a disarm read on a good reading, restored by a publish on a bad one 10 s later, does not count the disarmed gap', () => {
        const c = tenMs();
        c.arming.disarm(); // good reading: the 10 ms are counted, and nothing counts while disarmed
        c.advance(10_000);
        c.setBad(true);
        c.arming.publish(tierA(), true); // restored on a bad reading
        c.setBad(false);
        c.advance(1);
        c.arming.pointerdown(pointer(c.at()));
        expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
        expect(c.arming.state().dwell_ms).toBe(10);
      });

      it('a single bad reading elsewhere still moves nothing: only a transition on a bad reading forgets the gap', () => {
        const c = tenMs();
        c.setBad(true);
        expect(c.arming.state().dwell_ms).toBe(10); // a bad reading in a plain fold
        c.setBad(false);
        c.advance(5);
        expect(c.arming.state().dwell_ms).toBe(15); // the time since the last good reading counts
      });
    });

    it('a bad reading when the card is created does not stop the clock from counting later', () => {
      let t = 1000;
      let first = true;
      const arming = new Arming(() => (first ? ((first = false), Number.NaN) : t), true);
      arming.publish(tierA(), true);
      t += ARMING_DWELL_MS;
      expect(arming.state()).toMatchObject({ armed: true, dwell_ms: ARMING_DWELL_MS });
    });

    it('a clock that only ever reads NaN, or Infinity, never arms and refuses every click', () => {
      for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
        const arming = new Arming(() => value, true);
        arming.publish(tierA(), true);
        arming.pointerdown(pointer(0));
        expect(arming.state().armed, String(value)).toBe(false);
        expect(arming.state().dwell_ms).toBe(0);
        expect(refused(arming.activate(click(0, 1))), String(value)).not.toBe('allowed');
        expect(refused(arming.activate(click(0, 0))), String(value)).not.toBe('allowed');
      }
    });

    it('a change published on a bad reading is dated by the first good reading after it, and the card recovers with no new change', () => {
      let t = 1000;
      let bad = false;
      const arming = new Arming(() => (bad ? Number.NaN : t), true);
      arming.publish(tierA(1), true);
      t += ARMING_DWELL_MS + 10;
      expect(arming.state().armed).toBe(true);
      bad = true;
      arming.publish(tierA(2), true); // the change, on a bad reading
      expect(arming.state()).toMatchObject({ armed: false, changed_at: null, dwell_ms: 0 });
      t += 20;
      expect(arming.state()).toMatchObject({ armed: false, changed_at: null }); // still bad: nothing is dated yet
      bad = false;
      expect(arming.state()).toMatchObject({ armed: false, changed_at: t, dwell_ms: 0 }); // dated by the first good reading
      arming.pointerdown(pointer(t - 5)); // stamped before it
      t += ARMING_DWELL_MS;
      expect(refused(arming.activate(click(t, 1)))).toBe('initiator_before_change');
      expect(arming.state().armed).toBe(true);
      arming.pointerdown(pointer(t));
      expect(arming.activate(click(t, 1))).toEqual({ allow: true });
    });

    it('a later change replaces a pending one, and the pending date is never taken twice', () => {
      let t = 1000;
      let bad = false;
      const arming = new Arming(() => (bad ? Number.NaN : t), true);
      arming.publish(tierA(1), true);
      bad = true;
      arming.publish(tierA(2), true);
      bad = false;
      t += 5;
      arming.publish(tierA(3), true); // a good reading dates the pending change, then this change is dated by the same reading
      expect(arming.state().changed_at).toBe(t);
      t += 100;
      expect(arming.state().changed_at).toBe(1005); // not moved by the later readings
    });

    it('a bad reading when the card is shown again leaves it not armed, and the next good reading dates it', () => {
      const g = glitchy(Number.NaN);
      g.arming.publish(tierA(), true);
      g.advance(ARMING_DWELL_MS + 10);
      g.arming.setVisible(false);
      g.glitchOnCall(1); // setVisible(true): fold (call 0), mark reads the clock (call 1)
      g.arming.setVisible(true);
      g.glitchOnCall(0);
      expect(g.arming.state().armed).toBe(false); // the dwell is met, but nothing dates the arming: it does not look enabled
      g.advance(10);
      const stamped = g.at() - 5; // before the first good reading, handled after it
      g.arming.pointerdown(pointer(stamped));
      expect(refused(g.arming.activate(click(g.at(), 1)))).toBe('initiator_before_arming');
      expect(g.arming.state().armed).toBe(true); // that good reading dated the arming: no visibility change was needed
      g.advance(10);
      g.arming.pointerdown(pointer(g.at()));
      expect(g.arming.activate(click(g.at(), 1))).toEqual({ allow: true });
      g.arming.setVisible(false);
      g.advance(10);
      g.arming.setVisible(true);
      g.arming.pointerdown(pointer(g.at()));
      expect(g.arming.activate(click(g.at(), 1))).toEqual({ allow: true });
    });

    it('a click judged while the arming is undated is refused for the dwell, whatever the press that began it', () => {
      const g = glitchy(Number.NaN);
      g.arming.publish(tierA(), true);
      g.advance(ARMING_DWELL_MS + 10);
      g.arming.pointerdown(pointer(g.at())); // armed: a press that began while armed
      g.arming.setVisible(false);
      g.glitchOnCall(1);
      g.arming.setVisible(true); // undated: the bad reading is mark's
      g.glitchOnCall(1); // the click: the timestamp check reads the clock (call 0), judge folds it (call 1) on a bad reading
      expect(refused(g.arming.activate(click(g.at(), 1)))).toBe('dwell');
    });

    it('a card left undated by a bad reading is dated by the next good one, whichever call reads it', () => {
      const g = glitchy(Number.NaN);
      g.arming.publish(tierA(), true);
      g.advance(ARMING_DWELL_MS);
      g.arming.setVisible(false);
      g.glitchOnCall(1);
      g.arming.setVisible(true); // mark reads a bad clock
      g.advance(30);
      g.arming.pointerdown(pointer(g.at())); // the first good reading is this press's fold: armed from here
      expect(g.arming.activate(click(g.at(), 1))).toEqual({ allow: true });
    });

    it('a change published on a bad reading, with the first good reading 5 s later, counts none of the gap as dwell', () => {
      let t = 1000;
      let bad = false;
      const arming = new Arming(() => (bad ? Number.NaN : t), true);
      arming.publish(tierA(1), true);
      t += ARMING_DWELL_MS + 10;
      expect(arming.state().armed).toBe(true);
      bad = true;
      arming.publish(tierA(2), true);
      t += 5000;
      bad = false;
      expect(arming.state()).toMatchObject({ armed: false, dwell_ms: 0, changed_at: t }); // dated by the first good reading
      t += 1;
      arming.pointerdown(pointer(t)); // 1 ms after the dated change
      expect(refused(arming.activate(click(t, 1)))).toBe('dwell');
      expect(arming.state().dwell_ms).toBe(1);
    });
  });

  it('needs the caller to say whether the card is visible: left out, it is hidden and counts nothing', () => {
    let t = 0;
    // @ts-expect-error the second argument is required
    const arming = new Arming(() => t);
    arming.publish(tierA(), true);
    t += 10 * ARMING_DWELL_MS;
    expect(arming.state()).toMatchObject({ armed: false, dwell_ms: 0 });
    arming.setVisible(true);
    t += ARMING_DWELL_MS;
    expect(arming.state().armed).toBe(true);
    const shown = new Arming(() => t, true);
    shown.publish(tierA(), true);
    // @ts-expect-error not a boolean: hidden, as in the constructor
    shown.setVisible('yes');
    t += 10 * ARMING_DWELL_MS;
    expect(shown.state()).toMatchObject({ armed: false, dwell_ms: 0 });
    for (const truthy of ['yes', 1, {}, []]) {
      // @ts-expect-error not a boolean: hidden as well, whatever its truthiness
      const odd = new Arming(() => t, truthy);
      odd.publish(tierA(), true);
      t += 10 * ARMING_DWELL_MS;
      expect(odd.state(), String(truthy)).toMatchObject({ armed: false, dwell_ms: 0 });
    }
  });

  it('counts nothing before a first publish, and an unpublished card refuses everything', () => {
    const c = card();
    c.advance(5_000);
    expect(c.arming.state()).toEqual({ armed: false, fresh: false, dwell_ms: 0, remaining_ms: ARMING_DWELL_MS, changed_at: null });
    c.arming.pointerdown(pointer(c.at()));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('no_view');
  });

  it('counts only while the view is fresh: not-fresh data waits for a fresh read before any time is counted', () => {
    const c = card();
    c.arming.publish(tierA(), false);
    c.advance(5_000);
    expect(c.arming.state()).toMatchObject({ fresh: false, dwell_ms: 0 });
    expect(c.arming.publish(tierA(), true)).toBe('same');
    c.advance(ARMING_DWELL_MS - 1);
    expect(c.arming.state().armed).toBe(false);
    c.advance(1);
    expect(c.arming.state().armed).toBe(true);
  });
});

describe('a trusted activation whose initiating event came after the change', () => {
  it('allows a pointer click whose pointerdown came after the change and while visible', () => {
    const a = armed();
    expect(press(a)).toEqual({ allow: true });
  });

  it('refuses an untrusted click and settles nothing: element.click() and dispatchEvent never fire the control (mutant: a programmatic event)', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.down));
    expect(refused(a.arming.activate(click(a.at(), 1, { isTrusted: false })))).toBe('untrusted');
    expect(refused(a.arming.activate(click(a.at(), 0, { isTrusted: false })))).toBe('untrusted');
    expect(a.arming.activate(click(a.at(), 1))).toEqual({ allow: true }); // the pointerdown is still there for the real click
    a.arming.keydown(key(a.down));
    expect(refused(a.arming.activate(click(a.at(), 0, { isTrusted: false })))).toBe('untrusted');
    a.arming.keyup(up('Space', true));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // and so is the keydown
  });

  it('refuses a trusted click whose pointerdown is not trusted, and never records an untrusted keydown or keyup', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.down, { isTrusted: false }));
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('initiator_untrusted');
    tap(a.arming, a.down, { isTrusted: false }); // a script keydown makes no press: the trusted click is an assistive-technology click
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });

  it('refuses a pointer click with no pointerdown, one a keydown cannot serve, and one whose pointerdown came before the change (mutant: a pointerdown before the change)', () => {
    const c = card();
    c.arming.publish(tierA(1), true);
    c.advance(10);
    const early = c.at();
    c.advance(ARMING_DWELL_MS);
    c.arming.publish(tierA(2), true);
    c.advance(ARMING_DWELL_MS);
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('no_initiator');
    c.arming.keydown(key(c.at() - 1)); // a valid keydown does not serve a pointer click
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('no_initiator');
    c.arming.pointerdown(pointer(early));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_change');
  });

  it('allows a keyboard click whose single keydown came after the change', () => {
    const a = armed();
    tap(a.arming, a.down);
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.keydown({ isTrusted: true, timeStamp: a.down, code: 'Enter', key: 'Enter' }); // no `repeat` member at all
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // Enter clicks on keydown, before the keyup
    a.arming.keyup(up('Enter', true));
    tap(a.arming, a.down, { code: 'NumpadEnter' });
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });

  it('treats a detail 0 click with no key held and no pointerdown as an assistive-technology click, judged on its own time', () => {
    const a = armed();
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    expect(refused(a.arming.activate(click(a.at() - ARMING_DWELL_MS - 10_000, 0)))).toBe('initiator_before_change');
  });

  it('uses a pointerdown when a detail 0 click follows one and no key is held, and a click spends it whatever the outcome', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.down));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.pointerdown(pointer(a.before));
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_before_change');
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('no_initiator'); // spent by the refused click, allowed or not
  });

  it('needs the initiator strictly after the change: the same millisecond is before it', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    const changed = c.at();
    c.advance(ARMING_DWELL_MS);
    c.arming.pointerdown(pointer(changed));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_change');
    c.arming.pointerdown(pointer(changed + 1)); // after the change, but during the dwell
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_arming');
    c.arming.pointerdown(pointer(c.at()));
    expect(c.arming.activate(click(c.at(), 1))).toEqual({ allow: true });
  });

  it('refuses an initiator that came while the card was hidden, a pointerdown and a keydown alike (mutant: a keydown noted as visible)', () => {
    const a = armed();
    a.arming.setVisible(false);
    a.arming.pointerdown(pointer(a.down));
    a.arming.setVisible(true);
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('initiator_hidden');
    a.arming.setVisible(false);
    tap(a.arming, a.down);
    a.arming.setVisible(true);
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_hidden');
  });

  it('spends a pointerdown on an allowed click, and a released key on the click that follows it, allowed or not', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.down));
    expect(a.arming.activate(click(a.at(), 1))).toEqual({ allow: true });
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('no_initiator');
    tap(a.arming, a.before); // before the change
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_before_change');
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // spent: nothing held, an assistive-technology click
  });

  it('orders the refusals: untrusted, then a bad timestamp, no view, disarmed, hidden, dwell, then the initiator', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    c.arming.disarm();
    c.arming.setVisible(false);
    expect(refused(c.arming.activate(click(c.at() + 1, 1, { isTrusted: false })))).toBe('untrusted');
    expect(refused(c.arming.activate(click(c.at() + 1, 1)))).toBe('bad_timestamp');
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('disarmed');
    c.arming.publish(tierA(), true);
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('hidden');
    c.arming.setVisible(true);
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
    c.advance(ARMING_DWELL_MS);
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('no_initiator');
  });
});

describe('a key held across a change (the walkthrough V1 case: Space pressed before a change and released after it)', () => {
  /** Revision 1 armed, Space pressed on it, and the card changes to revision 2 five ms later. */
  function staleSpace() {
    const c = card();
    c.arming.publish(tierA(1), true);
    c.advance(ARMING_DWELL_MS + 10);
    c.arming.keydown(key(c.at()));
    c.advance(5);
    c.arming.publish(tierA(2), true);
    return c;
  }
  /** Release the Space and click, 750 ms later, trusted, as the browser does after the dwell. */
  const release = (c: ReturnType<typeof staleSpace>): Decision => {
    c.advance(ARMING_DWELL_MS);
    c.arming.keyup(up('Space', true));
    return c.arming.activate(click(c.at(), 0));
  };

  it('produces no command', () => {
    expect(refused(release(staleSpace()))).toBe('initiator_before_change');
  });

  it('is not wiped by a script click: element.click() or dispatchEvent in between is refused and leaves the keydown (P2-1)', () => {
    const c = staleSpace();
    expect(refused(c.arming.activate(click(c.at(), 0, { isTrusted: false })))).toBe('untrusted');
    c.advance(ARMING_DWELL_MS);
    expect(refused(c.arming.activate(click(c.at(), 0, { isTrusted: false })))).toBe('untrusted');
    c.arming.keyup(up('Space', true));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
  });

  it('is not wiped by a trusted pointer click refused for the dwell while Space is held', () => {
    const c = staleSpace();
    c.advance(100);
    c.arming.pointerdown(pointer(c.at()));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('dwell');
    c.advance(ARMING_DWELL_MS - 100);
    expect(refused(release(c))).toBe('initiator_before_change');
  });

  it('is not wiped by a pointer click that is allowed after the dwell while Space is still held', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    c.arming.pointerdown(pointer(c.at()));
    expect(c.arming.activate(click(c.at(), 1))).toEqual({ allow: true }); // the pointer press is its own initiator
    c.arming.keyup(up('Space', true));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
  });

  it('is not wiped by blur: the control losing focus releases the key somewhere else and keeps the press (P2-1)', () => {
    const c = staleSpace();
    c.arming.blur();
    expect(refused(release(c))).toBe('initiator_before_change');
  });

  it('is not overwritten by a later keydown of another key, such as Shift or Tab (P2-1)', () => {
    const c = staleSpace();
    c.advance(10);
    c.arming.keydown(key(c.at(), { code: 'ShiftLeft' }));
    c.arming.keyup(up('ShiftLeft', true));
    c.arming.keydown(key(c.at(), { code: 'Tab' }));
    expect(refused(release(c))).toBe('initiator_before_change');
  });

  it('is not renewed by a second keydown of the same key: an auto-repeat that reports repeat=false is still a repeat (P2-1)', () => {
    const c = staleSpace();
    c.advance(10);
    c.arming.keydown(key(c.at(), { repeat: false }));
    expect(refused(release(c))).toBe('initiator_repeat');
  });

  it('refuses a press begun after the change when the key auto-repeats while held, however repeat is reported', () => {
    const a = armed();
    a.arming.keydown(key(a.down));
    a.arming.keydown(key(a.down + 1, { repeat: false }));
    a.arming.keyup(up('Space', true));
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    a.arming.keydown(key(a.down + 2, { repeat: true })); // a keydown that is a repeat from the start, with the first one unseen
    a.arming.keyup(up('Space', true));
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    tap(a.arming, a.down + 3);
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // a fresh press is fine again
  });

  for (const [label, repeats] of [['no auto-repeat', []], ['auto-repeat with repeat=true', [true, true]], ['auto-repeat with repeat=false', [false, false]]] as [string, boolean[]][]) {
    for (const [what, enter] of [['an Enter pressed', true], ['an assistive-technology click arriving', false]] as [string, boolean][]) {
      it(`does not count ${what} while the stale Space is held as the Space click, then Space is released and clicks (${label}) (P2-A)`, () => {
        const c = staleSpace();
        c.advance(ARMING_DWELL_MS);
        for (const repeat of repeats) c.arming.keydown(key(c.at(), { repeat })); // the held Space auto-repeats
        const stale = repeats.length > 0 ? 'initiator_repeat' : 'initiator_before_change';
        if (enter) c.arming.keydown(key(c.at(), { code: 'Enter' }));
        expect(refused(c.arming.activate(click(c.at(), 0)))).toBe(stale); // the held Space is judged as well, and refuses
        if (enter) {
          c.arming.keyup(up('Enter', true));
          c.arming.keydown(key(c.at(), { code: 'Enter' }));
          expect(refused(c.arming.activate(click(c.at(), 0)))).toBe(stale); // and again for a second Enter
          c.arming.keyup(up('Enter', true));
        }
        c.arming.keyup(up('Space', true));
        expect(refused(c.arming.activate(click(c.at(), 0)))).toBe(stale); // Space's own click: still the press from before the change
        expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true }); // spent: a later click is an assistive-technology click
      });
    }
  }

  it('lets a pointer click and an untrusted click pass a held Space too, and a released Space clicks once', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    expect(refused(c.arming.activate(click(c.at(), 0, { isTrusted: false })))).toBe('untrusted');
    c.arming.pointerdown(pointer(c.at()));
    expect(c.arming.activate(click(c.at(), 1))).toEqual({ allow: true });
    c.arming.keyup(up('Space', true));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
  });

  it('leaves a pointerdown for its own click when a refused key click comes first', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    c.arming.pointerdown(pointer(c.at()));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change'); // the stale Space, not the pointer press
    expect(c.arming.activate(click(c.at(), 1))).toEqual({ allow: true });
  });

  it('keeps a Space that was released but never clicked (a browser that cancels a held Space) until the next click, which refuses it', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    c.arming.keydown(key(c.at(), { code: 'Enter' })); // another key interleaved: the browser cancels Space's click
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
    c.arming.keyup(up('Enter', true));
    c.arming.keyup(up('Space', true)); // no click follows
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change'); // the stale press is refused, not an assistive-technology click
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
  });

  it('ignores an untrusted keyup, so a script cannot delete a held Enter and let its next auto-repeat count as a fresh press (P3-B)', () => {
    const a = armed();
    a.arming.keydown(key(a.down, { code: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.keyup(up('Enter', false));
    a.arming.keydown(key(a.down + 1, { code: 'Enter', repeat: false })); // a platform that does not report repeat
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    a.arming.keyup(up('Enter', true));
    a.arming.keydown(key(a.down + 2, { code: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });

  it('ignores an untrusted keydown: it neither starts a press nor marks a held one as repeated (P3-B)', () => {
    const a = armed();
    a.arming.keydown(key(a.down));
    a.arming.keydown(key(a.down + 1, { isTrusted: false }));
    a.arming.keyup(up('Space', true));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });

  it('counts blur as a release (P3-C): a stale Space is spent by the next click instead of staying held', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    c.arming.blur();
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change'); // the released press has had its click
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
  });

  describe('a key held across a blur and a refocus (P3-1)', () => {
    for (const code of ['Space', 'Enter'] as const) {
      /** The key goes down at revision 1 (Enter clicks at once), the card changes, the control blurs and is focused again with the key still down. */
      const heldAcrossBlur = () => {
        const c = card();
        c.arming.publish(tierA(1), true);
        c.advance(ARMING_DWELL_MS + 10);
        c.arming.keydown(key(c.at(), { code }));
        if (code === 'Enter') expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
        c.advance(5);
        c.arming.publish(tierA(2), true);
        c.arming.blur();
        c.advance(ARMING_DWELL_MS);
        return c;
      };

      it(`${code}: an auto-repeat keydown after the refocus is a repeat even when the browser reports repeat=false`, () => {
        const c = heldAcrossBlur();
        c.arming.keydown(key(c.at(), { code, repeat: false }));
        if (code === 'Space') c.arming.keyup(up(code, true));
        expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_repeat');
      });

      it(`${code}: a keydown after the blur with no keyup seen is refused again and again, not only once`, () => {
        const c = heldAcrossBlur();
        for (let i = 0; i < 3; i += 1) {
          c.advance(1);
          c.arming.keydown(key(c.at(), { code, repeat: false }));
          expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_repeat');
        }
      });

      it(`${code}: a genuine re-press after the keyup (seen on window) is allowed`, () => {
        const c = heldAcrossBlur();
        c.arming.keyup(up(code, true));
        c.advance(1);
        tap(c.arming, c.at(), { code });
        expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
      });

      it(`${code}: an untrusted keyup does not end the key's hold, and a keyup for another key does not either`, () => {
        const c = heldAcrossBlur();
        c.arming.keyup(up(code, false));
        c.arming.keyup(up(code === 'Space' ? 'Enter' : 'Space', true));
        c.advance(1);
        c.arming.keydown(key(c.at(), { code, repeat: false }));
        expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_repeat');
      });
    }

    it('marks only the keys that were down at the blur: a release seen before it, or another key, is a fresh press afterwards', () => {
      const a = armed();
      tap(a.arming, a.down, { code: 'Space' }); // down and up before the blur
      a.arming.keydown(key(a.down, { code: 'Enter' }));
      a.arming.blur(); // only Enter was down
      a.arming.keyup(up('Enter', true));
      a.advance(1);
      tap(a.arming, a.at(), { code: 'Space' });
      expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      a.arming.blur(); // a second blur with nothing down adds nothing
      a.advance(1);
      tap(a.arming, a.at(), { code: 'Space' });
      expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    });
  });

  it('lets a stale pointerdown refuse one assistive-technology click, not every one until a blur (P3-A)', () => {
    const c = card();
    c.arming.publish(tierA(1), true);
    c.advance(10);
    c.arming.pointerdown(pointer(c.at())); // pressed, then dragged off the control: no click
    c.advance(ARMING_DWELL_MS);
    c.arming.publish(tierA(2), true);
    c.advance(ARMING_DWELL_MS);
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
  });

  it('judges Enter, which clicks on keydown, once per press: auto-repeat clicks and a held Enter across a change produce nothing', () => {
    const a = armed();
    a.arming.keydown(key(a.down, { code: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.keydown(key(a.down + 1, { code: 'Enter', repeat: true }));
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    a.arming.keyup(up('Enter', true));
    a.arming.keydown(key(a.down + 2, { code: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.publish(tierA(2), true); // changes while Enter is held
    a.advance(ARMING_DWELL_MS);
    a.arming.keydown(key(a.at(), { code: 'Enter', repeat: true }));
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    a.arming.keyup(up('Enter', true));
    a.arming.keydown(key(a.at(), { code: 'Enter' }));
    a.advance(1);
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });

  it('does not judge a click by a key that is not an activation key: a Tab pressed before the change, whose keyup went elsewhere', () => {
    const c = card();
    c.arming.publish(tierA(1), true);
    c.advance(ARMING_DWELL_MS + 10);
    c.arming.keydown(key(c.at(), { code: 'Tab' }));
    c.advance(5);
    c.arming.publish(tierA(2), true);
    c.advance(ARMING_DWELL_MS);
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true }); // an assistive-technology click
  });

  it('lets one Enter keydown click once: a second trusted detail 0 click while it is still held is a repeat', () => {
    const a = armed();
    a.arming.keydown(key(a.down, { code: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    a.arming.keyup(up('Enter', true));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // released and spent: nothing held
  });

  it('judges every held activation key: a stale Space refuses a click that a fresh Enter began', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    c.arming.keydown(key(c.at(), { code: 'Enter' }));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
  });

  it('pins the order of precedence: a stale key outranks a valid pointerdown for a detail 0 click', () => {
    const c = staleSpace();
    c.advance(ARMING_DWELL_MS);
    c.arming.pointerdown(pointer(c.at()));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
  });

  it('drops a released press that never clicked when the same key is pressed again, and a blur drops the pointer press', () => {
    const a = armed();
    tap(a.arming, a.before); // pressed and released before the change; no click
    tap(a.arming, a.down);
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.pointerdown(pointer(a.down));
    a.arming.blur();
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('no_initiator');
    a.arming.keyup(up('Space', true)); // a keyup for nothing held is ignored
  });

  it('settles the keys on a refused trusted detail 0 click too, so a released press is not judged twice', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    tap(c.arming, c.at() + 1);
    c.advance(10);
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('dwell');
    c.advance(ARMING_DWELL_MS);
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true }); // spent: an assistive-technology click
  });
});

describe('a press must begin while the view is armed (S-P3-1, a deviation from the DP-45 wording)', () => {
  /** Revision 1 armed, then a change to revision 2; `at()` is the change time and the dwell ends 750 ms later. */
  function justChanged() {
    const c = card();
    c.arming.publish(tierA(1), true);
    c.advance(ARMING_DWELL_MS + 10);
    c.arming.publish(tierA(2), true);
    return { ...c, changed: c.at() };
  }

  it('refuses a pointer press that began 10 ms after the change when its click comes after the dwell', () => {
    const c = justChanged();
    c.advance(10);
    c.arming.pointerdown(pointer(c.at()));
    c.advance(ARMING_DWELL_MS - 10);
    expect(c.arming.state().armed).toBe(true);
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_arming');
  });

  it('refuses a Space press that began 10 ms after the change, released and clicked after the dwell', () => {
    const c = justChanged();
    c.advance(10);
    c.arming.keydown(key(c.at()));
    c.advance(ARMING_DWELL_MS);
    c.arming.keyup(up('Space'));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_arming');
  });

  it('refuses a press that began at +100 ms the same way, and a click whose own timestamp is before arming', () => {
    const c = justChanged();
    c.advance(100);
    c.arming.pointerdown(pointer(c.at()));
    c.advance(ARMING_DWELL_MS);
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_arming');
    expect(refused(c.arming.activate(click(c.changed + ARMING_DWELL_MS - 1, 0)))).toBe('initiator_before_arming'); // handled late
  });

  it('judges a press by its own timeStamp, not by when it was handled: stamped in the dwell, handled after it (P3-1)', () => {
    const c = justChanged();
    c.advance(10);
    const stamped = c.at();
    c.advance(ARMING_DWELL_MS + 40); // the main thread was blocked: handled at +800
    c.arming.pointerdown(pointer(stamped));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_arming');
    c.arming.keydown(key(stamped));
    c.arming.keyup(up('Space'));
    expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_arming');
  });

  it('allows a press stamped exactly at the arming moment, handled later, but not one stamped a millisecond before', () => {
    const c = justChanged();
    c.advance(ARMING_DWELL_MS + 40);
    const armedAt = c.changed + ARMING_DWELL_MS;
    c.arming.pointerdown(pointer(armedAt - 1));
    expect(refused(c.arming.activate(click(c.at(), 1)))).toBe('initiator_before_arming');
    c.arming.pointerdown(pointer(armedAt));
    expect(c.arming.activate(click(c.at(), 1))).toEqual({ allow: true });
    tap(c.arming, armedAt);
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
  });

  it('keeps the moment of arming through a redundant setVisible(true) and a publish of the same value', () => {
    const c = justChanged();
    c.advance(ARMING_DWELL_MS + 100);
    const armedAt = c.changed + ARMING_DWELL_MS;
    c.arming.setVisible(true);
    c.advance(50);
    expect(c.arming.publish(tierA(2), true)).toBe('same');
    c.advance(50);
    expect(refused(c.arming.activate(click(armedAt - 1, 0)))).toBe('initiator_before_arming');
    expect(c.arming.activate(click(armedAt, 0))).toEqual({ allow: true });
  });

  it('allows a press that begins after the dwell, from the first millisecond of arming', () => {
    const c = justChanged();
    c.advance(ARMING_DWELL_MS);
    c.arming.pointerdown(pointer(c.at()));
    expect(c.arming.activate(click(c.at() + 0, 1))).toEqual({ allow: true });
    tap(c.arming, c.at() + 0);
    expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
    expect(c.arming.activate(click(c.changed + ARMING_DWELL_MS, 0))).toEqual({ allow: true }); // its own timestamp at arming
  });

  it('dates the arming from the moment the dwell ran out, not from when anyone looked', () => {
    const c = justChanged();
    c.advance(5 * ARMING_DWELL_MS); // nobody asked in between
    expect(refused(c.arming.activate(click(c.changed + ARMING_DWELL_MS - 1, 0)))).toBe('initiator_before_arming');
    expect(c.arming.activate(click(c.changed + ARMING_DWELL_MS, 0))).toEqual({ allow: true });
    expect(c.arming.activate(click(c.changed + 3 * ARMING_DWELL_MS, 0))).toEqual({ allow: true });
  });

  it('dates the arming after a hidden period by the visible time only', () => {
    const c = justChanged();
    c.advance(300);
    c.arming.setVisible(false);
    c.advance(700);
    c.arming.setVisible(true); // 450 ms of dwell are left
    c.advance(1000);
    const armedAt = c.changed + 300 + 700 + 450;
    expect(refused(c.arming.activate(click(armedAt - 1, 0)))).toBe('initiator_before_arming');
    expect(c.arming.activate(click(armedAt, 0))).toEqual({ allow: true });
  });

  it('dates a restored arming from the fresh read, and a hidden or disarmed press is refused after it', () => {
    const a = armed();
    a.arming.disarm();
    a.advance(50);
    a.arming.pointerdown(pointer(a.at())); // noted while disarmed
    a.arming.publish(a.view, true);
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('initiator_before_arming');
    a.advance(10);
    expect(refused(a.arming.activate(click(a.at() - 11, 0)))).toBe('initiator_before_arming'); // just before the fresh read
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });

  it('stops being armed while hidden and dates the re-arming from the moment the card shows again', () => {
    const a = armed();
    a.arming.setVisible(false);
    a.advance(100);
    const hiddenAt = a.at();
    a.arming.setVisible(true);
    expect(refused(a.arming.activate(click(hiddenAt - 50, 0)))).toBe('initiator_before_arming');
    expect(a.arming.activate(click(hiddenAt, 0))).toEqual({ allow: true });
  });

  it('keeps a press that began while armed valid across a disarm and a fresh read of the same value', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.at())); // armed now
    a.arming.disarm();
    a.advance(100);
    a.arming.publish(a.view, true);
    expect(a.arming.activate(click(a.at(), 1))).toEqual({ allow: true });
    tap(a.arming, a.at());
    a.arming.disarm();
    a.arming.publish(a.view, true);
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });
});

describe('keys named by key when code names nothing (S-P3-2)', () => {
  for (const code of ['', 'Unidentified']) {
    for (const repeat of [true, false]) {
      it(`an Enter with code ${JSON.stringify(code)} held across a change and auto-repeating (repeat=${repeat}) produces no allowed click`, () => {
        const c = card();
        c.arming.publish(tierA(1), true);
        c.advance(ARMING_DWELL_MS + 10);
        c.arming.keydown(key(c.at(), { code, key: 'Enter' }));
        expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true }); // Enter clicks on keydown, at revision 1
        c.advance(5);
        c.arming.publish(tierA(2), true);
        for (let i = 0; i < 3; i += 1) {
          c.advance(ARMING_DWELL_MS);
          c.arming.keydown(key(c.at(), { code, key: 'Enter', repeat }));
          expect(refused(c.arming.activate(click(c.at(), 0))), `repeat ${i}`).toBe('initiator_repeat');
        }
        c.arming.keyup(up(code, true, { key: 'Enter' }));
        c.advance(ARMING_DWELL_MS);
        c.arming.keydown(key(c.at(), { code, key: 'Enter' })); // a fresh press, after the dwell
        expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
      });
    }

    it(`a Space with code ${JSON.stringify(code)} pressed before a change and released after it produces no command`, () => {
      const c = card();
      c.arming.publish(tierA(1), true);
      c.advance(ARMING_DWELL_MS + 10);
      c.arming.keydown(key(c.at(), { code, key: ' ' }));
      c.advance(5);
      c.arming.publish(tierA(2), true);
      c.advance(ARMING_DWELL_MS);
      c.arming.keyup(up(code, true, { key: ' ' }));
      expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
    });

    it(`a key with code ${JSON.stringify(code)} that is not an activation key is ignored`, () => {
      const c = card();
      c.arming.publish(tierA(1), true);
      c.advance(ARMING_DWELL_MS + 10);
      c.arming.keydown(key(c.at(), { code, key: 'Shift' }));
      c.advance(5);
      c.arming.publish(tierA(2), true);
      c.advance(ARMING_DWELL_MS);
      expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true });
    });
  }

  for (const code of ['', 'Unidentified']) {
    it(`keeps two different keys apart when both have code ${JSON.stringify(code)}: a stale Space is not renamed by a fresh Enter`, () => {
      const c = card();
      c.arming.publish(tierA(1), true);
      c.advance(ARMING_DWELL_MS + 10);
      c.arming.keydown(key(c.at(), { code, key: ' ' }));
      c.advance(5);
      c.arming.publish(tierA(2), true);
      c.advance(ARMING_DWELL_MS);
      c.arming.keydown(key(c.at(), { code, key: 'Enter' }));
      expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change'); // the Space, judged on its own first keydown
    });
  }

  describe('a keyup whose code differs from its keydown ends the same press (P3-2)', () => {
    type Id = { code: string; key: string };
    const pairs: [string, Id, Id][] = [
      ['Space, then no code', { code: 'Space', key: ' ' }, { code: '', key: ' ' }],
      ['Space, then Unidentified', { code: 'Space', key: ' ' }, { code: 'Unidentified', key: ' ' }],
      ['no code, then Space', { code: '', key: ' ' }, { code: 'Space', key: ' ' }],
      ['Enter, then no code', { code: 'Enter', key: 'Enter' }, { code: '', key: 'Enter' }],
      ['no code, then Enter', { code: '', key: 'Enter' }, { code: 'Enter', key: 'Enter' }],
      ['NumpadEnter, then no code', { code: 'NumpadEnter', key: 'Enter' }, { code: '', key: 'Enter' }],
      ['no code, then NumpadEnter', { code: '', key: 'Enter' }, { code: 'NumpadEnter', key: 'Enter' }]
    ];
    const onKeydown = (id: Id): boolean => id.key === 'Enter';

    for (const [label, down, release] of pairs) {
      it(`${label}: the press ends, and a fresh press after it is allowed`, () => {
        const a = armed();
        a.arming.keydown(key(a.down, down));
        if (onKeydown(down)) expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.arming.keyup(up(release.code, true, { key: release.key }));
        if (!onKeydown(down)) expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.advance(1);
        a.arming.keydown(key(a.at(), down)); // not a repeat of a press that never ended
        if (!onKeydown(down)) a.arming.keyup(up(down.code, true, { key: down.key }));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      });

      it(`${label}: a blur does not make the hold permanent`, () => {
        const a = armed();
        a.arming.keydown(key(a.down, down));
        a.arming.blur();
        a.arming.keyup(up(release.code, true, { key: release.key })); // seen on window after the blur
        a.advance(1);
        a.arming.keydown(key(a.at(), down));
        if (!onKeydown(down)) a.arming.keyup(up(down.code, true, { key: down.key }));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      });
    }

    describe('a keyup never ends a different named key (P3-1)', () => {
      /** A held press (Enter clicks at once) of the given key, then `release` comes up, then the browser auto-repeats it with repeat=false. */
      const heldThenKeyup = (down: Id, release: Id): Decision => {
        const a = armed();
        a.arming.keydown(key(a.down, down));
        if (onKeydown(down)) expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.arming.keyup(up(release.code, true, { key: release.key }));
        a.advance(1);
        a.arming.keydown(key(a.at(), { ...down, repeat: false }));
        return a.arming.activate(click(a.at(), 0));
      };
      const ENTER: Id = { code: 'Enter', key: 'Enter' };
      const NUMPAD: Id = { code: 'NumpadEnter', key: 'Enter' };
      const REMAPPED: Id = { code: 'KeyA', key: 'Enter' };

      it('a NumpadEnter tap does not release a held Enter, and an Enter tap does not release a held NumpadEnter', () => {
        expect(refused(heldThenKeyup(ENTER, NUMPAD))).toBe('initiator_repeat');
        expect(refused(heldThenKeyup(NUMPAD, ENTER))).toBe('initiator_repeat');
      });

      it('a remapped key neither releases a held Enter or NumpadEnter, nor is released by them', () => {
        expect(refused(heldThenKeyup(ENTER, REMAPPED))).toBe('initiator_repeat');
        expect(refused(heldThenKeyup(NUMPAD, REMAPPED))).toBe('initiator_repeat');
        expect(refused(heldThenKeyup(REMAPPED, ENTER))).toBe('initiator_repeat');
        expect(refused(heldThenKeyup(REMAPPED, NUMPAD))).toBe('initiator_repeat');
      });

      it('a second device sending a code-less Enter keyup cannot release a press tracked by its own code, only a press tracked by key', () => {
        expect(refused(heldThenKeyup(REMAPPED, { code: '', key: 'Enter' }))).toBe('initiator_repeat');
        expect(heldThenKeyup({ code: '', key: 'Enter' }, { code: '', key: 'Enter' })).toEqual({ allow: true }); // the mismatch-free case: the same press ends
      });

      it('a Space keyup that names another key does not release a held Space', () => {
        const a = armed();
        a.arming.keydown(key(a.down, { code: 'Space', key: ' ' }));
        a.arming.keyup(up('KeyB', true, { key: ' ' }));
        a.arming.keydown(key(a.at(), { code: 'Space', key: ' ', repeat: false }));
        a.arming.keyup(up('Space', true, { key: ' ' }));
        expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
      });

      it('after a blur, a named keyup for another key leaves a physical key remembered as down, and ends one tracked by key', () => {
        const a = armed();
        a.arming.keydown(key(a.down, ENTER));
        a.arming.keydown(key(a.down, { code: '', key: ' ' }));
        a.arming.blur();
        a.arming.keyup(up('NumpadEnter', true, { key: 'Enter' }));
        a.arming.keyup(up('KeyB', true, { key: ' ' }));
        a.advance(1);
        a.arming.keydown(key(a.at(), { ...ENTER, repeat: false }));
        expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat'); // the physical Enter is still down
        a.arming.keyup(up('Enter', true, { key: 'Enter' }));
        a.advance(1);
        a.arming.keydown(key(a.at(), { code: '', key: ' ' })); // the code-less Space press ended with the keyup that named its key
        a.arming.keyup(up('', true, { key: ' ' }));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      });

      it('after a blur that dropped a clicked press tracked by key, a keyup that names another key still clears the memory of it', () => {
        const a = armed();
        a.arming.keydown(key(a.down, { code: '', key: 'Enter' }));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // clicked: blur drops the press and remembers the key as down
        a.arming.blur();
        a.arming.keyup(up('NumpadEnter', true, { key: 'Enter' })); // seen on window: it ends the code-less press
        a.advance(1);
        a.arming.keydown(key(a.at(), { code: '', key: 'Enter' }));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.arming.keyup(up('', true, { key: 'Enter' }));
        a.arming.blur(); // a physical Enter that clicked, dropped by blur, is not cleared by another named key
        a.arming.keydown(key(a.at(), ENTER));
        a.arming.keyup(up('Enter', true, { key: 'Enter' }));
        a.advance(1);
        a.arming.keydown(key(a.at(), ENTER));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.arming.blur();
        a.arming.keyup(up('NumpadEnter', true, { key: 'Enter' }));
        a.advance(1);
        a.arming.keydown(key(a.at(), { ...ENTER, repeat: false }));
        expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
      });

      it('a keyup that names a key ends the press tracked by key, so a mismatch still recovers', () => {
        for (const release of [NUMPAD, ENTER, REMAPPED]) {
          expect(heldThenKeyup({ code: '', key: 'Enter' }, release), JSON.stringify(release)).toEqual({ allow: true });
        }
      });
    });

    it('still refuses a stale press whose keyup names it differently', () => {
      const c = card();
      c.arming.publish(tierA(1), true);
      c.advance(ARMING_DWELL_MS + 10);
      c.arming.keydown(key(c.at(), { code: 'Space', key: ' ' }));
      c.advance(5);
      c.arming.publish(tierA(2), true);
      c.advance(ARMING_DWELL_MS + 1);
      c.arming.keyup(up('', true, { key: ' ' }));
      expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change');
    });

    it('ends only the press that the keyup names: a Space keyup leaves a held Enter, and a key that is neither is ignored', () => {
      const a = armed();
      a.arming.keydown(key(a.down, { code: 'Enter', key: 'Enter' }));
      expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      a.arming.keyup(up('', true, { key: ' ' }));
      a.arming.keyup(up('KeyQ', true, { key: 'q' }));
      a.arming.keyup(up('', true, { key: 'constructor' }));
      a.arming.keydown(key(a.at(), { code: 'Enter', key: 'Enter', repeat: false }));
      expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat'); // Enter is still held
    });
  });

  describe('a key that names nothing is tracked as a press of its own (N3)', () => {
    for (const [code, name] of [['', 'Unidentified'], ['Unidentified', 'Unidentified'], ['', '']] as [string, string][]) {
      const nothing = { code, key: name };
      const label = `code ${JSON.stringify(code)} and key ${JSON.stringify(name)}`;

      it(`${label}: held across a change and auto-repeating, its clicks never take the assistive-technology path`, () => {
        const c = card();
        c.arming.publish(tierA(1), true);
        c.advance(ARMING_DWELL_MS + 10);
        c.arming.keydown(key(c.at(), nothing));
        expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true }); // its first click, at revision 1
        c.advance(5);
        c.arming.publish(tierA(2), true);
        for (let i = 0; i < 3; i += 1) {
          c.advance(ARMING_DWELL_MS);
          c.arming.keydown(key(c.at(), { ...nothing, repeat: false }));
          expect(refused(c.arming.activate(click(c.at(), 0))), `repeat ${i}`).toBe('initiator_repeat');
        }
      });

      it(`${label}: a press held from before the change refuses an assistive-technology click while it is held, and ends with a keyup that names nothing`, () => {
        const c = card();
        c.arming.publish(tierA(1), true);
        c.advance(ARMING_DWELL_MS + 10);
        c.arming.keydown(key(c.at(), nothing));
        c.advance(5);
        c.arming.publish(tierA(2), true);
        c.advance(ARMING_DWELL_MS);
        expect(refused(c.arming.activate(click(c.at(), 0)))).toBe('initiator_before_change'); // judged against the held press
        c.arming.keyup(up(code, true, { key: name }));
        expect(c.arming.activate(click(c.at(), 0))).toEqual({ allow: true }); // spent and ended: an assistive-technology click
      });

      it(`${label}: a keyup that names nothing ends it, and a fresh press after the dwell is allowed`, () => {
        const a = armed();
        a.arming.keydown(key(a.down, nothing));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.arming.keyup(up(code, true, { key: name }));
        a.advance(1);
        a.arming.keydown(key(a.at(), nothing));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      });

      it(`${label}: blur ends it, and its next keydown is a repeat until a keyup naming nothing is seen`, () => {
        const a = armed();
        a.arming.keydown(key(a.down, nothing));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
        a.arming.blur(); // the clicked press is dropped, and the key is remembered as down
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true }); // nothing held: an assistive-technology click
        a.advance(1);
        a.arming.keydown(key(a.at(), { ...nothing, repeat: false }));
        expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
        a.arming.keyup(up(code, true, { key: name }));
        a.advance(1);
        a.arming.keydown(key(a.at(), nothing));
        expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      });
    }

    it('is not ended by a named keyup, and an untrusted nameless keydown is ignored', () => {
      const a = armed();
      a.arming.keydown(key(a.down, { code: '', key: 'Unidentified' }));
      expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
      a.arming.keyup(up('KeyQ', true, { key: 'q' }));
      a.arming.keyup(up('Enter', true, { key: 'Enter' }));
      a.advance(1);
      a.arming.keydown(key(a.at(), { code: '', key: 'Unidentified', repeat: false }));
      expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat'); // still held
      const b = armed();
      b.arming.keydown(key(b.down, { code: '', key: 'Unidentified', isTrusted: false }));
      expect(b.arming.activate(click(b.at(), 0))).toEqual({ allow: true }); // no press: an assistive-technology click
    });
  });

  it('recognises Enter by key whatever the code says, and a click on its keydown clicks once', () => {
    const a = armed();
    a.arming.keydown(key(a.at(), { code: 'KeyA', key: 'Enter' })); // a remapped key
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('initiator_repeat');
    a.arming.keyup(up('KeyA', true, { key: 'Enter' }));
  });

  it('tracks a press under its code when there is one: the key of a keyup does not rename it', () => {
    const a = armed();
    a.arming.keydown(key(a.at(), { code: 'Enter', key: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    a.arming.keyup(up('Enter', true, { key: 'Other' })); // same code: the press ends
    a.arming.keydown(key(a.at(), { code: 'Enter', key: 'Enter' }));
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });
});

describe('the time base: a timeStamp ahead of the clock is refused', () => {
  it('refuses a click ahead of now(), and one that is not a number', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.down));
    expect(refused(a.arming.activate(click(a.at() + 1, 1)))).toBe('bad_timestamp');
    a.arming.pointerdown(pointer(a.down)); // each refused pointer click spent the one before
    expect(refused(a.arming.activate(click(Number.NaN, 1)))).toBe('bad_timestamp');
    a.arming.pointerdown(pointer(a.down));
    expect(a.arming.activate(click(a.at(), 1))).toEqual({ allow: true }); // now() itself is fine
  });

  it('refuses a pointerdown and a keydown ahead of now(), as when a caller passes epoch milliseconds against performance.now()', () => {
    const a = armed();
    a.arming.pointerdown(pointer(a.at() + 5));
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('bad_timestamp');
    a.arming.pointerdown(pointer(Number.NaN));
    expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('bad_timestamp');
    tap(a.arming, a.at() + 5);
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('bad_timestamp');
    tap(a.arming, Date.now() + 1_000_000);
    expect(refused(a.arming.activate(click(a.at(), 0)))).toBe('bad_timestamp');
    tap(a.arming, a.at());
    expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
  });
});

describe('a change needs the re-arm', () => {
  const changes: [string, BoundView, BoundView][] = [
    ['a changed revision', tierA(1), tierA(2)],
    ['a changed digest with an unchanged revision (mutant)', tierA(1, 'd1'), tierA(1, 'd2')],
    ['a changed pin_state with unchanged digests', tierB(1, 'c1', 'p1', 'normal'), tierB(1, 'c1', 'p1', 'anomaly')],
    ['a pin_state that appears', tierA(1), { ...tierA(1), pin_state: 'normal' }],
    ['a changed content_digest alone (Tier B)', tierB(1, 'c1', 'p1'), tierB(1, 'c2', 'p1')],
    ['a changed review_pin_v2_sha256 alone (Tier B)', tierB(1, 'c1', 'p1'), tierB(1, 'c1', 'p2')],
    ['a covering digest that disappears', tierB(1), { revision: 1, pin_state: 'normal', digests: { content_digest: 'c1' } }],
    ['a covering digest that appears under another name', { revision: 1, digests: { a: 'x' } }, { revision: 1, digests: { b: 'x' } }],
  ];

  for (const [name, before, after] of changes) {
    it(`restarts the dwell and rejects an earlier initiator: ${name}`, () => {
      const a = armed(before);
      expect(press(a)).toEqual({ allow: true });
      const earlier = a.at();
      a.arming.pointerdown(pointer(earlier));
      a.advance(5);
      expect(a.arming.publish(after, true)).toBe('changed');
      expect(a.arming.state()).toMatchObject({ armed: false, fresh: true, dwell_ms: 0, remaining_ms: ARMING_DWELL_MS });
      a.advance(ARMING_DWELL_MS);
      expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('initiator_before_change');
      expect(press(a, a.at())).toEqual({ allow: true });
    });

    it(`keeps a disarmed view disarmed after a fresh read, until the re-arm: ${name}`, () => {
      const a = armed(before);
      a.arming.disarm();
      expect(a.arming.publish(after, true)).toBe('changed');
      expect(a.arming.state()).toMatchObject({ armed: false, dwell_ms: 0 });
      a.advance(ARMING_DWELL_MS - 1);
      expect(refused(press(a, a.at()))).toBe('dwell');
      a.advance(1);
      expect(press(a, a.at())).toEqual({ allow: true });
    });
  }

  it('does not restore arming on a not-fresh read of a changed value, and the dwell runs only from the fresh read of it', () => {
    const a = armed();
    a.arming.disarm();
    expect(a.arming.publish(tierA(2), false)).toBe('changed');
    a.advance(5_000);
    expect(a.arming.state()).toMatchObject({ fresh: false, dwell_ms: 0 });
    expect(a.arming.publish(tierA(2), true)).toBe('same');
    a.advance(ARMING_DWELL_MS);
    expect(a.arming.state().armed).toBe(true);
  });

  it('disarms in the same step when a changed view is published as not fresh, while it was armed', () => {
    const a = armed();
    expect(a.arming.publish(tierA(2), false)).toBe('changed');
    expect(a.arming.state().armed).toBe(false);
  });
});

describe('disarm and the restore without a new activation', () => {
  for (const cause of ['a stream.reset', 'a link bump', 'an invalidate that concerns the view']) {
    it(`disarms on ${cause}, and a fresh read with the same revision and digests restores arming with the dwell kept`, () => {
      const a = armed();
      a.arming.keydown(key(a.down)); // a Space press that began while armed
      a.arming.disarm();
      expect(a.arming.state()).toMatchObject({ armed: false, fresh: false });
      a.arming.pointerdown(pointer(a.at()));
      expect(refused(a.arming.activate(click(a.at(), 1)))).toBe('disarmed');
      a.advance(60_000);
      expect(a.arming.state().armed).toBe(false);
      expect(a.arming.publish(a.view, false)).toBe('same'); // a read that does not cover the bump restores nothing
      expect(a.arming.state().armed).toBe(false);
      expect(a.arming.publish({ ...a.view, digests: { ...a.view.digests } }, true)).toBe('same');
      expect(a.arming.state()).toMatchObject({ armed: true, fresh: true, dwell_ms: ARMING_DWELL_MS });
      // no new activation: the press from before the disarm still serves, and the dwell is not asked for again
      a.arming.keyup(up('Space'));
      expect(a.arming.activate(click(a.at(), 0))).toEqual({ allow: true });
    });
  }

  it('freezes the dwell while disarmed, then asks only for what is left', () => {
    const c = card();
    c.arming.publish(tierA(), true);
    c.advance(500);
    c.arming.disarm();
    c.advance(5_000);
    expect(c.arming.state()).toMatchObject({ dwell_ms: 500, remaining_ms: 250 });
    c.arming.publish(tierA(), true);
    c.advance(249);
    expect(c.arming.state().armed).toBe(false);
    c.advance(1);
    expect(c.arming.state().armed).toBe(true);
  });

  it('is idempotent: a second disarm and a same read that is already fresh change nothing', () => {
    const a = armed();
    a.arming.disarm();
    a.arming.disarm();
    expect(a.arming.publish(a.view, true)).toBe('same');
    expect(a.arming.publish(a.view, true)).toBe('same');
    expect(a.arming.state()).toMatchObject({ armed: true, dwell_ms: ARMING_DWELL_MS });
  });

  it('does not let a not-fresh same read disarm a fresh view', () => {
    const a = armed();
    expect(a.arming.publish(a.view, false)).toBe('same');
    expect(a.arming.state().armed).toBe(true);
  });

  it('stores its own copy of the digests, so a caller that mutates its object cannot make a change look unchanged', () => {
    const digests: Record<string, string> = { digest: 'd1' };
    const a = armed({ revision: 1, digests });
    digests['digest'] = 'd2';
    expect(a.arming.publish({ revision: 1, digests }, true)).toBe('changed');
  });

  it('reads an own key only: an inherited name is not a digest', () => {
    const a = armed({ revision: 1, digests: { digest: 'd1' } });
    expect(a.arming.publish({ revision: 1, digests: { toString: 'd1' } }, true)).toBe('changed');
  });
});
