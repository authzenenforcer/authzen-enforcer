#!/usr/bin/env bash
# Prints the newest release (major.minor.patch) of a Maven Central artifact, read from its
# maven-metadata.xml. Usage: latest-release.sh <groupId> <artifactId>
#
# Central sometimes answers 429 when it limits the rate of requests, and sometimes a short-lived
# 404 or a server error for a file it has. Each of these is tried again, a 429 after a longer
# wait, so that the limit has time to pass; the waits add up to at most ten minutes. An answer
# without a release version counts as a failed attempt, so that a cut-off file cannot pass.
set -uo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <groupId> <artifactId>" >&2
  exit 2
fi
# CENTRAL_URL lets a test point the script at a local server
url="${CENTRAL_URL:-https://repo.maven.apache.org/maven2}/${1//.//}/$2/maven-metadata.xml"

attempts=5
file=$(mktemp)
trap 'rm -f "$file"' EXIT

for attempt in $(seq 1 "$attempts"); do
  # Emptied first, as curl leaves the file alone when an answer has no body. Without -f, so that
  # the status code of a failed answer is known; curl's own status tells a complete answer from
  # one that was cut off after a 200, which holds only the older versions.
  : > "$file"
  status=$(curl -sS --connect-timeout 20 --max-time 60 -o "$file" -w '%{http_code}' "$url")
  curl_status=$?
  if [[ "$status" == 200 && "$curl_status" -ne 0 ]]; then
    reason="an answer that was cut off (curl status $curl_status)"
  elif [[ "$status" == 200 ]]; then
    version=$(grep -oE '<version>[0-9]+\.[0-9]+\.[0-9]+</version>' "$file" \
      | sed -E 's/<\/?version>//g' | sort -V | tail -n 1)
    if [[ -n "$version" ]]; then
      echo "$version"
      exit 0
    fi
    reason="an answer without a release version"
  else
    # 000: no answer at all, such as a refused connection or a timeout
    reason="status $status"
  fi
  if [[ "$attempt" -lt "$attempts" ]]; then
    if [[ "$status" == 429 ]]; then
      wait=$((attempt * 60))
      echo "::warning::Maven Central limited the rate of requests for $url; trying again in $wait seconds" >&2
    else
      wait=$((attempt * 15))
      echo "::warning::Maven Central gave $reason for $url; trying again in $wait seconds" >&2
    fi
    sleep "$wait"
  fi
done
echo "::error::Maven Central gave $reason for $url after $attempts attempts" >&2
exit 1
