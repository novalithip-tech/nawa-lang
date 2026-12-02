"""Command-line entry points of the installed package (nawa-check, nawa-run, lenscheck)."""
import runpy
import sys


def check():
    import nawa
    nawa.main([sys.argv[0], "check"] + sys.argv[1:])


def run():
    import ribosome
    ribosome.main([sys.argv[0]] + sys.argv[1:])


def lenscheck():
    runpy.run_module("lenscheck", run_name="__main__")
