# -*- mode: python ; coding: utf-8 -*-
import os
from pathlib import Path
import jaraco.text

jaraco_text_dir = str(Path(jaraco.text.__file__).parent)

block_cipher = None

a = Analysis(
    ['ThreatMindDesktop.py'],
    pathex=[],
    binaries=[],
    datas=[
        ('favicon.ico', '.'),
        (os.path.join(jaraco_text_dir, 'Lorem ipsum.txt'), 'jaraco/text'),
    ],
    hiddenimports=[
        'watchdog.observers.winapi',
        'PIL',
        'PIL.Image',
        'PIL.ImageTk',
        'PIL.IcoImagePlugin',
        'jaraco.text',
        'jaraco.functools',
        'jaraco.context',
        'pystray',          # for system tray
        'schedule',         # for background scheduler
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='ThreatMind',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['favicon.ico'],
)