#!/bin/bash
set -e
cd "$(dirname "$0")/../docs"
echo "Building documentation..."
mkdocs build
echo "Done! Output: docs/site/"
echo "To preview: mkdocs serve"
