@echo off
REM Run on Windows with Python 3.10+. Produces dist\PatchPilot.exe (GUI + built-in MCP server on 127.0.0.1:8765)
python -m pip install -e . pyinstaller
pyinstaller --noconsole --onefile --name PatchPilot --collect-all mcp --collect-all uvicorn run_gui.py
