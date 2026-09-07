"""Unit tests for AST parser."""

import pytest
import tempfile
import os
from pathlib import Path

from exude.ast_parser import ASTParser, parse_codebase


def test_parse_simple_file():
    """Test parsing a simple Python file."""
    # Create temporary file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("""
import os
import pandas as pd

def main():
    data = pd.read_csv('data.csv')
    return data
""")
        temp_file = f.name
    
    try:
        result = parse_codebase(temp_file)
        assert result is not None
        assert "ast_representation" in result or "file_path" in result
    finally:
        os.unlink(temp_file)


def test_parse_directory():
    """Test parsing a directory."""
    # Create temporary directory with Python files
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create test file
        test_file = Path(temp_dir) / "test.py"
        test_file.write_text("""
import numpy as np

def calculate(x):
    return np.mean(x)
""")
        
        result = parse_codebase(temp_dir)
        assert result is not None
        assert "files" in result or "ast_representation" in result


@pytest.mark.asyncio
async def test_static_security_checks():
    """Test static security checks."""
    from exude.ast_parser.static_checks import check_codebase
    
    # Create file with security issues
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("""
import os

user_input = input("Enter file: ")
data = eval(user_input)
os.system("rm -rf /")
""")
        temp_file = f.name
    
    try:
        result = check_codebase(temp_file)
        assert result is not None
        assert "findings" in result or len(result) > 0
    finally:
        os.unlink(temp_file)








