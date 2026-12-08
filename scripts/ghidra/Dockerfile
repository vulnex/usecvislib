#
# VULNEX -Universal Security Visualization Library-
#
# File: scripts/ghidra/Dockerfile
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#
# Ghidra 11.4.2 (official release, with the native decompiler) to run
# ExportControlFlow.py headless and record test fixtures. See README.md.

FROM eclipse-temurin:21-jdk
RUN apt-get update && apt-get install -y --no-install-recommends unzip gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.4.2_build/ghidra_11.4.2_PUBLIC_20250826.zip
ADD ${GHIDRA_URL} /tmp/ghidra.zip
RUN unzip -q /tmp/ghidra.zip -d /opt && rm /tmp/ghidra.zip && ln -s /opt/ghidra_11.4.2_PUBLIC /opt/ghidra \
 && test -x /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile
ENV GHIDRA_HOME=/opt/ghidra
WORKDIR /work
