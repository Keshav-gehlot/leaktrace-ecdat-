"""`python -m leaktrace <command>`; also the entry point of the Windows build, where a
double-click (no command) starts the local server and opens the console."""
import sys

from leaktrace.cli import main

if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(main(args or (["start"] if getattr(sys, "frozen", False) else ["--help"])))
