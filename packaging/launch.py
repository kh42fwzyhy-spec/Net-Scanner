"""Entry point that PyInstaller turns into switchscan.exe."""

import sys

from switchscan.gui import main

sys.exit(main())
