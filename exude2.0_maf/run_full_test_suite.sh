#!/bin/bash
# Bash script to run full test suite for Exude2.0 MAF

echo "========================================"
echo "Exude2.0 MAF - Full Test Suite"
echo "========================================"
echo ""

# Step 1: Verify databases
echo "Step 1: Verifying databases..."
python verify_databases.py
DB_STATUS=$?

if [ $DB_STATUS -ne 0 ]; then
    echo ""
    echo "❌ Databases not ready!"
    echo "   Please run: ./setup_databases.sh"
    exit 1
fi

echo ""
echo "✅ Databases verified"
echo ""

# Step 2: Run comprehensive tests
echo "Step 2: Running comprehensive test suite..."
python test_full_system.py
TEST_STATUS=$?

echo ""

if [ $TEST_STATUS -eq 0 ]; then
    echo "========================================"
    echo "✅ ALL TESTS PASSED!"
    echo "========================================"
    echo ""
    echo "System is ready for use!"
else
    echo "========================================"
    echo "❌ SOME TESTS FAILED"
    echo "========================================"
    echo ""
    echo "Please check the errors above."
fi

exit $TEST_STATUS





