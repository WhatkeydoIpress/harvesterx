#!/usr/bin/env python3
"""HARVESTX — Recon & Web Intelligence Toolkit.
28
Entry point. All logic lives in the harvestx/ package.
For authorized security testing and research only.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from harvestx.cli import main

if __name__ == "__main__":
    main()
