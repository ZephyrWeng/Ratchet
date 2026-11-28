#!/usr/bin/env bash
# Fetch a real open-source Java library's sources so the scanner pipeline can be
# exercised on code nobody wrote for the demo.
#
# Default: log4j-core 2.14.1 — the version vulnerable to Log4Shell, so semgrep
# has something real to find and the result is easy to sanity-check by hand.
set -euo pipefail

OUT="${1:-examples/oss-java}"
URL="${2:-https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1-sources.jar}"

mkdir -p "$OUT"

# Keep the jar next to the target directory and delete only that file: a broad
# recursive delete on a temp path is both unnecessary and easy to get wrong.
JAR="${OUT%/}/../.oss-sources.jar"

echo "fetching $URL"
curl -fsSL "$URL" -o "$JAR"

echo "extracting to $OUT"
unzip -q -o "$JAR" -d "$OUT"
rm -f "$JAR"

COUNT="$(find "$OUT" -name '*.java' | wc -l | tr -d ' ')"
echo "done: $COUNT java file(s) in $OUT"
