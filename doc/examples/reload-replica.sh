#!/bin/sh
# reload-replica.sh: empty the database of a replica and load it anew
#
#   sh reload-replica.sh dc=foobar          load it anew
#   sh reload-replica.sh -back dc=foobar    put the old database back
#
# Run as root on the replica, never on the master. The old database is kept
# in DIRECTORY.old. If nothing arrives in $WAIT seconds, it is put back.
# At the end the number of entries is shown: before, now, branch.
: "${CONF:=/usr/local/etc/openldap/slapd.conf}"
: "${OWNER:=ldap:ldap}"
: "${WAIT:=60}"
PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/bin:/sbin:$PATH
die() { echo "$*" >&2; exit 1; }
back=
[ "$1" != -back ] || { back=1; shift; }
base=$1
case $base in *=*) ;; *) die "usage: reload-replica.sh [-back] dc=foobar" ;; esac
[ ! -d "$(dirname "$CONF")/slapd.d" ] || die "slapd.d exists, slapd does not use $CONF"

# directory and syncrepl of the database with this suffix
set -- "$(awk -v base="$base" '
  function done() { if (tolower(s) == tolower(base)) print d "|" r }
  { v = $2; gsub(/"/, "", v); k = tolower($1) }
  k == "database" { done(); s = d = r = "" }
  k == "suffix" { s = v }
  k == "directory" { d = v }
  k == "syncrepl" { r = "syncrepl" }
  END { done() }' "$CONF")"
dir=${1%%|*}
[ -n "$dir" ] || die "no database for $base in $CONF"
[ "${1#*|}" = syncrepl ] || die "no syncrepl for $base in $CONF: this is not a replica"

restore() {
  service slapd stop
  rm -rf "$dir.new"
  mv "$dir" "$dir.new" && mv "$dir.old" "$dir" && rm -rf "$dir.new"
  service slapd start
}
if [ -n "$back" ]; then
  [ -d "$dir.old" ] || die "$dir.old does not exist"
  restore; echo "the old database is back"; exit
fi
[ -d "$dir" ] || die "$dir does not exist"
[ ! -e "$dir.old" ] || die "$dir.old exists already: delete it, if the last reload was good"
[ -z "$(find "$dir" -mindepth 1 -type d)" ] || die "$dir has directories in it, do this one by hand"

list() {
  slapcat -f "$CONF" -b "$base" -o ldif-wrap=no 2>/dev/null | grep '^dn: ' |
    sed -E -e 's/^.*[Aa]uthorized[Ss]ervice=([^,]+),uid=.*/\1/' \
      -e 's/^dn: .*,ou=[Pp]eople,.*/root accounts/' -e 's/^dn: (.*,)?(ou=[^,]+),dc=.*/\2/' -e 's/^dn: //'
}
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
list | sort > "$tmp/before"
echo "entries before: $(grep -c . "$tmp/before")"

service slapd stop
if ! mv "$dir" "$dir.old"; then service slapd start; die "$dir can not be renamed, nothing changed"; fi
mkdir -m 700 "$dir"
[ ! -f "$dir.old/DB_CONFIG" ] || cp -p "$dir.old/DB_CONFIG" "$dir/"
chown "$OWNER" "$dir"
service slapd start

n=0; same=0; t=0
while [ "$same" -lt 3 ]; do
  sleep 5; t=$((t + 5)); old=$n
  n=$(list | grep -c .)
  echo "entries now: $n"
  if [ "$n" -gt 0 ] && [ "$n" = "$old" ]; then same=$((same + 1)); else same=0; fi
  if [ "$n" = 0 ] && [ "$t" -ge "$WAIT" ]; then
    restore; die "nothing arrived in $WAIT seconds, the old database is back"
  fi
done
list | sort > "$tmp/now"
echo; echo "before     now  branch"
{ sed 's/^/B /' "$tmp/before"; sed 's/^/N /' "$tmp/now"; } | awk '
  { w = $1; sub(/^. /, ""); all[$0] = 1; if (w == "B") b[$0]++; else n[$0]++ }
  END { for (x in all) printf "%6d  %6d  %s\n", b[x], n[x], x }' | sort -k3
echo; echo "old database: $dir.old. It holds old password hashes, delete it when all works."
