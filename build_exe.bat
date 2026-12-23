@echo off
REM Run on Windows with Python 3.10+. Produces dist\PatchPilot.exe (WebView2 GUI + built-in MCP server on 127.0.0.1:8765)
python -m pip install -e . pyinstaller
pyinstaller --noconsole --onefile --name PatchPilot --collect-all mcp --collect-all uvicorn --collect-all webview --collect-all pythonnet --collect-all clr_loader --hidden-import clr --hidden-import clr_loader --hidden-import pythonnet --add-data "patchpilot/web;patchpilot/web" run_gui.py
