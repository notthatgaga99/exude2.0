#!/bin/bash
# Installation script for Agent Framework POC dependencies

echo "========================================"
echo "Installing Agent Framework POC Dependencies"
echo "========================================"
echo

echo "Step 1: Installing core dependencies..."
pip install langchain langchain-community langchain-core httpx pyyaml
if [ $? -ne 0 ]; then
    echo "ERROR: Failed to install core dependencies"
    exit 1
fi

echo
echo "Step 2: Installing Exude2.0 dependencies..."
pip install -r exude/requirements.txt
if [ $? -ne 0 ]; then
    echo "WARNING: Some Exude dependencies may have failed"
fi

echo
echo "Step 3: Verifying installation..."
python test_dependencies.py
if [ $? -ne 0 ]; then
    echo "WARNING: Some dependencies may be missing"
    exit 1
fi

echo
echo "========================================"
echo "Installation complete!"
echo "========================================"
echo
echo "You can now test the Agent Framework POC:"
echo "  python test_agent_framework_poc.py"
echo







