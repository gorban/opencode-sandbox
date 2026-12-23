"""`print_text.py long|hostile`: prints a long line (the log cap case) or a line that imitates workflow commands and escape codes."""
import sys

if sys.argv[1] == 'long':
    print('x' * 5000)
else:
    print("::error::injected\n::set-output name=x::y\r\x1b[31mé")
