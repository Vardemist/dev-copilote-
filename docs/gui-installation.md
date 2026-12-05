# Installation d'ARES Desktop

ARES Desktop est une dépendance facultative. Le moteur ARES peut être installé
sans PySide6.

## Linux

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[gui]"
ares-gui
```

Les paquets système Qt peuvent être nécessaires selon la distribution, par
exemple les bibliothèques OpenGL et clavier sous Ubuntu.

Pour une distribution Ubuntu desktop, les dépendances Qt xcb suivantes peuvent
être nécessaires :

```bash
sudo apt install libgl1 libegl1 libxkbcommon0 libxkbcommon-x11-0 \
  libxcb-cursor0 libxcb-render-util0 libxcb-icccm4 libxcb-image0 \
  libxcb-util1 libxcb-shape0 libxcb-keysyms1
```

## Windows

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[gui]"
ares-gui
```

## Dépendances de développement

```bash
pip install -e ".[gui-dev]"
pytest
```
