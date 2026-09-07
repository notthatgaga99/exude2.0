@echo off
REM Installation script for Agent Framework POC dependencies
echo ========================================
echo Installing Agent Framework POC Dependencies
echo ========================================
echo.

echo Step 1: Installing core dependencies...
pip install langchain langchain-community langchain-core httpx pyyaml
if errorlevel 1 (
    echo ERROR: Failed to install core dependencies
    pause
    exit /b 1
)

echo.
echo Step 2: Installing Exude2.0 dependencies...
pip install -r exude/requirements.txt
if errorlevel 1 (
    echo WARNING: Some Exude dependencies may have failed
)

echo.
echo Step 3: Verifying installation...
python test_dependencies.py
if errorlevel 1 (
    echo WARNING: Some dependencies may be missing
    pause
    exit /b 1
)

echo.
echo ========================================
echo Installation complete!
echo ========================================
echo.
echo You can now test the Agent Framework POC:
echo   python test_agent_framework_poc.py
echo.
pause







