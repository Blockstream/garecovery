#! /usr/bin/env bash
set -e

pycodestyle --max-line-length=100
pytest
python3 setup.py sdist
