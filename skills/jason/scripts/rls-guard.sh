#!/usr/bin/env bash
# Heuristic RLS guard for a Supabase schema (no database needed).
# Reads every .sql under supabase/ and nested supabase/ projects (monorepos):
# schema files first, then migrations in file order, which have the last word.
# Skips tests/, functions/, .temp/, .branches/. Fails when a public table's
# final state is "RLS off", and when supabase/ exists but holds no SQL (nothing
# was checked); warns on policies using (true). Strips comments and function
# bodies, reads DO blocks, handles quoted identifiers, ONLY, IF [NOT] EXISTS,
# unlogged/temp tables.
# Ignores RLS statements inside string literals and tracks DROP TABLE.
# Limits: no rename tracking; only the public schema (add schemas exposed
# in supabase/config.toml [api] schemas). Authoritative check: the db-rules job
# in templates/pr-gates.yml (queries pg_class after `supabase db start`).
# ship-gate.cjs contains a stronger version of this check (single-pass SQL
# lexer, renames, SET SCHEMA, multi-table DROP); prefer it.
# Usage: bash rls-guard.sh [repo-root]
set -euo pipefail
cd "${1:-.}"
sql_files() {  # $1: a supabase folder. Schema files first, then migrations (file order)
  find -L "$1/" -path "$1/migrations" -prune -o \
    \( -path "$1/tests" -o -path "$1/functions" -o -path "$1/.temp" -o -path "$1/.branches" \) -prune -o \
    -name '*.sql' -print0 | sort -z
  if [ -d "$1/migrations" ]; then find -L "$1/migrations/" -name '*.sql' -print0 | sort -z; fi
}
check_project() {
local dir="$1"
[ -n "$(sql_files "$dir" | tr -d '\0')" ] || {
  echo "::error file=$dir::no .sql schema under $dir/: RLS not checked. Commit the schema (supabase db dump --schema public -f supabase/schema.sql) or remove this job"
  return 1
}
# Exit 1 on failure on every platform (GNU xargs turns a child's exit 1 into 123).
if sql_files "$dir" | xargs -0 -r perl -0777 -e '
  my $id = qr/(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_\$]*)/;
  my (%rls, %src, %pending, %mig); my $fail = 0;
  sub norm { my $n = shift; $n =~ /^"/ ? substr($n,1,-1) =~ s/""/"/gr : lc $n }
  for my $f (@ARGV) {
    open my $fh, "<", $f or die "$f: $!"; local $_ = <$fh>;
    s{/\*.*?\*/}{ }gs; s{--[^\n]*}{ }g;               # strip comments
    # A DO block runs now, so its DDL counts; other $$ bodies are dropped.
    s{(\bdo\s+(?:language\s+\w+\s+)?)?\$(\w*)\$(.*?)\$\2\$}{defined $1 ? " ; $3 ; " : " "}gise; s/\s+/ /g;
    my $is_mig = $f =~ m{(?:^|/)supabase/migrations/};
    print "::warning file=${f}::policy open to everyone: $1\n"
      while /\b(create policy .{0,200}?(?:using|with check) ?\( ?(?:true|1 ?= ?1|auth\.role\(\) ?= ?'"'"'authenticated'"'"'|auth\.uid\(\) is not null) ?\))/gi;
    s{\bE'"'"'(?:[^'"'"'\\]|\\.|'"'"''"'"')*'"'"'}{'"'"''"'"'}gi; s{'"'"'(?:[^'"'"']|'"'"''"'"')*'"'"'}{'"'"''"'"'}g;   # strip string literals
    while (/\b(?:create (temp |temporary |global temp |local temp )?(?:unlogged )?table (?:if not exists )?(?:($id)\.)?($id)|alter table (?:if exists )?(?:only )?(?:($id)\.)?($id) (enable|disable) row level security|drop table (?:if exists )?(?:($id)\.)?($id))/gi) {
      my ($tmp, $cs, $ct, $as, $at, $op, $ds, $dt) = ($1, $2, $3, $4, $5, $6, $7, $8);
      if (defined $dt) {                               # DROP TABLE
        next if defined $ds && norm($ds) ne "public";
        delete $rls{norm($dt)}; delete $src{norm($dt)}; delete $mig{norm($dt)}; next;
      }
      if (defined $ct) {                               # CREATE TABLE
        next if $tmp || (defined $cs && norm($cs) ne "public");
        my $t = norm($ct);
        # First CREATE in the migrations overrides what a schema file said.
        if ($is_mig ? !$mig{$t}++ : !exists $rls{$t}) { $rls{$t} = $is_mig ? 0 : ($pending{$t} // 0); $src{$t} = $f; }
      } else {                                         # ALTER TABLE ... RLS
        next if defined $as && norm($as) ne "public";
        my $t = norm($at); my $on = lc($op) eq "enable" ? 1 : 0;
        if (exists $rls{$t}) { $rls{$t} = $on } elsif (!$is_mig) { $pending{$t} = $on }
      }
    }
  }
  for (sort keys %rls) { next if $rls{$_}; print "::error file=$src{$_}::public.$_ has no RLS after all schema files\n"; $fail = 1 }
  my $n = scalar keys %rls;
  my $files = scalar @ARGV;
  print $n ? "OK: RLS enabled on all $n public table(s) in $files file(s)\n" : "no public tables found in $files SQL file(s)\n" unless $fail;
  exit $fail;
'
then return 0; else return 1; fi
}

status=0; found=0
if [ -d supabase ]; then found=1; check_project supabase || status=1; fi
while IFS= read -r -d '' d; do  # nested projects: a config, migrations/ or SQL inside
  d="${d#./}"
  [ "$d" = supabase ] && continue
  if [ -f "$d/config.toml" ] || [ -d "$d/migrations" ] || [ -n "$(sql_files "$d" | tr -d '\0')" ]; then
    found=1; check_project "$d" || status=1
  fi
done < <(find . \( -name node_modules -o -name .git -o -name .venv -o -name venv -o -name Pods \) -prune -o -type d -name supabase -print0)
[ "$found" = 1 ] || echo "no supabase/ folder: skipped"
exit "$status"
