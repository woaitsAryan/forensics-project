#!/bin/bash

echo "=========================================="
echo "Insider Threat Detection System - Installer"
echo "=========================================="
echo ""

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Error: Python 3 is not installed"
    exit 1
fi

echo "✓ Python 3 detected: $(python3 --version)"
echo ""

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
    echo "✓ Virtual environment created"
else
    echo "✓ Virtual environment already exists"
fi

echo ""
echo "Activating virtual environment..."
source venv/bin/activate

echo ""
echo "Installing dependencies..."
pip install --upgrade pip -q
pip install -r requirements.txt -q

echo ""
echo "=========================================="
echo "Starting Analysis..."
echo "=========================================="
echo ""

python3 main.py

echo ""
echo "=========================================="
echo "Done!"
echo "=========================================="
echo ""
echo "To view the database:"
echo "  sqlite3 insider_threat.db"
echo ""
echo "To run again:"
echo "  source venv/bin/activate"
echo "  python3 main.py"

