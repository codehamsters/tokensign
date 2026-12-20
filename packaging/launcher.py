"""Entry point for the packaged app (PyInstaller)."""
import multiprocessing
import sys

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from tokensign.cli import main
    # Finder/Explorer may pass extra arguments such as -psn_0_12345 on old macOS.
    sys.argv = [a for a in sys.argv if not a.startswith("-psn_")]
    main()
