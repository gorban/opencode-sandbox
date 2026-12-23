"""The playground links of the docs are removed by a scan that takes time linear in the text, and it matches exactly what upstream's
pattern matches.

Upstream's pattern is `\\[([^\\]]+)\\]\\((https://svelte\\.dev)?/playground.+\\)` with `.` any character but a line terminator (the
four of JavaScript), replaced by the text of the link. The pattern backtracks without a bound: a line that holds many `[...](/playground`
and no `)` after them is scanned again from each of them. `svelte_docs.remove_playground_links` finds the same links by remembering the
first `]` after a position and the last `)` of a line. Here the pattern is the reference, and the scan must agree with it on the cases
of the docs, on every string of a small alphabet up to a length, and on random strings of the same pieces."""

import itertools
import random
import re
import time
import unittest

from tools.dashboard import svelte_docs as sd

REFERENCE = re.compile(r'\[([^\]]+)\]\((https://svelte\.dev)?/playground' + '[^\\n\\r\\u2028\\u2029]' + r'+\)')


def reference(text):
    return REFERENCE.sub(r'\1', text)


CASES = (
    '',
    'no link here',
    'See [the playground](/playground/abc?x=1) here.\nAnd [other](https://svelte.dev/playground/def) there.\n',
    '[a](/playground)',                                   # the body needs one character: `/playground` then `)` is no link
    '[a](/playground/)',
    '[a](/playground/x(y)) tail) and more',               # greedy: up to the last `)` of the line
    '[a](/playground/x) text (with parens) end',
    '[a](/playground/x)\n[b](/playground/y)\n',
    '[a](/playground/x\n)',                               # a line terminator inside: no link
    '[a](/playground/x\r)',
    '[a](/playground/x )',
    '[a](/playground/x )',
    '[a\nb](/playground/x)',                              # the text may hold a newline
    '[a[b](/playground/x)',                               # the text runs from the first `[` to the first `]`
    '[[a]](/playground/x)',
    '[](/playground/x)',
    '[a]  (/playground/x)',
    '[a](https://svelte.dev/playground)',
    '[a](https://svelte.dev/playground/x)',
    '[a](https://svelte.dev/playgroundx)',
    '[a](https://svelte.dev/other/playground/x)',
    '[a](http://svelte.dev/playground/x)',
    '[a](/playground[b](/playground/y)',
    '[a](/playground/x [b](/playground/y)',
    '[a](/playground/x)) [b](/playground/y)',
    '[a](/playground/x ) [b](/playground/y)',
    '[a](/playground/x)[b](/playground/y)[c](/playground/z)',
    '[a](/playground/x',
    '[a](/playground/x) [b](/pl',
    '[a] [b](/playground/x)',
    ']](/playground/x) [a](/playground/y)',
    '[a](/playground/)) ',
    '(/playground/x) [a](/playground/y) )',
)


class SameAsTheUpstreamPattern(unittest.TestCase):
    def check(self, text):
        self.assertEqual(sd.remove_playground_links(text), reference(text), repr(text))

    def test_the_cases_of_the_docs_and_the_edges(self):
        for text in CASES:
            self.check(text)

    def test_the_real_page_text_goes_through_the_same_function(self):
        body = 'x [a](/playground/1) y\n<!-- llm-ignore-start -->\n[b](/playground/2)\n<!-- llm-ignore-end -->\nz [c](https://svelte.dev/playground/3)\n'
        self.assertEqual(sd.page_text(body), reference(sd.remove_llm_ignore_blocks(body)))

    def test_every_string_of_a_small_alphabet_up_to_a_length(self):
        pieces = ('[', ']', '(', ')', '/playground', 'https://svelte.dev', 'a', '\n')
        count = 0
        for length in range(0, 6):
            for combo in itertools.product(pieces, repeat=length):
                self.check(''.join(combo))
                count += 1
        self.assertGreater(count, 30000)

    def test_every_line_terminator_ends_the_body(self):
        for terminator in ('\n', '\r', ' ', ' ', '\r\n'):
            for text in ('[a](/playground/x%s)', '[a](/playground/x)%s)', '[a](/playground/x%s) [b](/playground/y)'):
                self.check(text % terminator)

    def test_random_strings_of_the_same_pieces(self):
        rng = random.Random(235)
        pieces = ['[', ']', '(', ')', '/playground', 'https://svelte.dev', 'a', 'b c', '\n', '\r', ' ', ' ',
                  '[x](/playground', '[](', ') ', '(/playground', '/playground/x)', '))', '[[', ']]']
        for _ in range(6000):
            self.check(''.join(rng.choice(pieces) for _ in range(rng.randint(1, 40))))


class TimeIsLinear(unittest.TestCase):
    """Inputs that make the pattern rescan a line from each of many starts (hundreds of thousands of characters on one line)."""

    LIMIT = 5.0           # seconds; the scan takes a small fraction of it, the pattern would take minutes to hours

    def timed(self, text, expected=None):
        started = time.monotonic()
        result = sd.remove_playground_links(text)
        took = time.monotonic() - started
        self.assertLess(took, self.LIMIT, 'took %.1f s for %d characters' % (took, len(text)))
        if expected is not None:
            self.assertEqual(result, expected)
        return result

    def test_many_starts_on_one_line_and_no_closing_parenthesis(self):
        text = '[a](/playground/x ' * 40000
        self.assertEqual(self.timed(text), text)

    def test_many_opening_brackets_and_no_closing_bracket(self):
        text = '[' * 600000
        self.assertEqual(self.timed(text), text)

    def test_many_closed_brackets_that_are_not_links(self):
        text = '[a]' * 200000
        self.assertEqual(self.timed(text), text)

    def test_one_long_line_with_many_links_and_one_parenthesis_at_the_end(self):
        self.timed('[a](/playground/x ' * 40000 + ')', 'a')
        self.assertEqual(sd.remove_playground_links('[a](/playground/x ' * 3 + ')'), 'a')
        self.assertEqual(reference('[a](/playground/x ' * 3 + ')'), 'a')

    def test_many_links_on_many_lines(self):
        text = '[a](/playground/x)\n' * 100000
        self.assertEqual(self.timed(text), 'a\n' * 100000)

    def test_many_links_on_one_line_each_ending_at_the_last_parenthesis(self):
        text = '[a](/playground/x) ' * 50000
        # greedy: the first link runs to the last `)` of the line and the rest is inside it
        self.assertEqual(self.timed(text), 'a ')

    def test_a_long_text_between_the_brackets(self):
        text = '[' + 'a' * 600000 + '](/playground/x)'
        self.assertEqual(self.timed(text), 'a' * 600000)


if __name__ == '__main__':
    unittest.main()
