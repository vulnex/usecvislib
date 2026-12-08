#
# VULNEX -Universal Security Visualization Library-
#
# File: importers/__init__.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.2
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Importers: turn other tools' exports into USecVisLib configurations.

Each importer parses an export (JSON) and returns a config dict; none runs
the tool it reads. See ``radare2`` for control flow graphs.
"""
