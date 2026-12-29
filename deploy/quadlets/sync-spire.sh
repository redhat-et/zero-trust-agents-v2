#!/usr/bin/env bash
# Make SPIRE's list of agents match a file from "tarvik deploy".
set -euo pipefail
cd_from=$PWD
cd "$(dirname "$0")"
# shellcheck source=common.sh
. ./common.sh

usage() {
  cat <<USAGE
Usage: sync-spire.sh <spire-entries.json> [--prune]

  --prune  Also delete agents that aren't in the file
USAGE
}

file='' prune=''
for arg; do
  case $arg in
    --prune) prune=1 ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option $arg" ;;
    *) file=$arg ;;
  esac
done
[ -n "$file" ] || { usage >&2; exit 1; }
case $file in /*) ;; *) file=$cd_from/$file ;; esac
[ -r "$file" ] || die "can't read $file"
command -v jq >/dev/null || die "jq is missing"

agents="spiffe://$(trust_domain)/agent/"
jq -e --arg p "$agents" '.entries | type == "array" and all(.[]; (.spiffe_id | startswith($p)) and (.selectors | length > 0))' \
  "$file" >/dev/null || die "$file needs a list \"entries\" with only agents below $agents"

# For each agent: the same entry stays, another one is updated or replaced.
plan=$(spire entry show -output json | jq --slurpfile want "$file" --arg p "$agents" '
  def id: "spiffe://" + .trust_domain + .path;
  def key: {spiffe_id, parent_id, selectors: (.selectors | map({type, value}) | sort)};
  [.entries[] | {entry_id: .id, spiffe_id: (.spiffe_id | id), parent_id: (.parent_id | id), selectors}
    | select(.spiffe_id | startswith($p))] as $have
  | [$want[0].entries[] | key] | unique as $want
  | [$have[] | select(key as $k | $want | index($k) | not)] as $other
  | [$want[] | select(. as $w | [$have[] | key] | index($w) | not)] as $missing
  | [$missing | group_by(.spiffe_id)[] | .[0].spiffe_id as $i | [$other[] | select(.spiffe_id == $i)] as $o
      | to_entries[] | .value + {entry_id: $o[.key].entry_id}] as $changes
  | {create: [$changes[] | select(.entry_id == null) | del(.entry_id)],
     update: [$changes[] | select(.entry_id != null)]}
  | .update as $u
  | . + {delete: [$other[] | select(.entry_id as $e | [$u[].entry_id] | index($e) | not)]}')

count() { jq ".$1 | length" <<<"$plan"; }
for action in create update; do
  [ "$(count $action)" = 0 ] && continue
  jq "{entries: .$action}" <<<"$plan" | spire entry $action -data - >/dev/null ||
    die "SPIRE refused to $action entries. Run the command again to see what is left"
done
jq -r '(.create[] | "created  " + .spiffe_id), (.update[] | "updated  " + .spiffe_id)' <<<"$plan"

if [ "$(count delete)" != 0 ]; then
  if [ -n "$prune" ]; then
    jq -r '.delete[] | "deleting " + .spiffe_id' <<<"$plan"
    jq -r '.delete[].entry_id' <<<"$plan" | while read -r id; do
      spire entry delete -entryID "$id" </dev/null >/dev/null
    done
  else
    jq -r '.delete[] | "not in the file: " + .spiffe_id' <<<"$plan"
    echo "Add --prune to delete these. Until then, they can still get an identity."
  fi
fi
echo "$(jq '.entries | length' "$file") agents in the file, $(count create) created, $(count update) updated"
