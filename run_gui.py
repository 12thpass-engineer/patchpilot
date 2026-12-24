import sys
if "--link" in sys.argv:            # started by an AI app: only the small link, no window
    from patchpilot.link import main
else:
    from patchpilot.gui import main
main()
