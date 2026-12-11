#!/usr/bin/env python3
import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)

if __name__ == "__main__":
    if "--cli" in sys.argv:
        from cli import main
        sys.exit(main([a for a in sys.argv[1:]]))
    from gui.app import run
    sys.exit(run())
