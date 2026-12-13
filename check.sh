#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -B -m unittest -v test_pipeline
python3 -B release.py demo
