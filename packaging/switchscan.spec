# PyInstaller recipe for the single-file Windows app. Build with packaging/build_windows.ps1.
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules, copy_metadata

root = Path(SPECPATH).parent
icon = str(root / "switchscan" / "switchscan.ico")

# pysnmp loads its MIB modules, and ntc-templates its parsing templates, from disk at run time
datas, binaries, hiddenimports = collect_all("pysnmp")
datas += collect_data_files("ntc_templates") + copy_metadata("ntc_templates") + [(icon, "switchscan")]
hiddenimports += collect_submodules("netmiko") + ["switchscan.selftest"]

a = Analysis([str(root / "packaging" / "launch.py")], pathex=[str(root)], datas=datas,
             binaries=binaries, hiddenimports=hiddenimports, excludes=["pytest", "PIL", "numpy"])
exe = EXE(PYZ(a.pure), a.scripts, a.binaries, a.datas, name="switchscan", icon=icon,
          console=False, upx=False)
