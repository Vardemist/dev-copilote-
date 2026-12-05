# PyInstaller specification for ARES Desktop.
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = collect_submodules("ares")

a = Analysis(
    ["src/ares/gui/main.py"],
    pathex=["src"],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    name="ARES-Desktop",
    debug=False,
    strip=False,
    upx=False,
    console=False,
)
