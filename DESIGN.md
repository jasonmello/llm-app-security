# DESIGN.md

What people see from this project is mostly text: the agent's answers, the
reports it writes, the script output and the README. This file records how
that text looks and sounds, taken from `skills/jason/SKILL.md`,
`skills/jason/01-AUDIT.md`, `skills/jason/scripts/ship-gate.cjs` and
`README.md`. When one of those changes a format, change it here in the same PR.

## Principles

1. **Readable by a non-specialist.** Each item says what is wrong, what
   someone could do with it, how to fix it and how long the fix takes.
2. **Verdict first.** The answer opens with the decision (deploy or not) and
   the worst thing an attacker could do today, in one sentence.
3. **Honest limits.** Observed, inferred and unknown are kept apart. A clean
   result is "no findings in the covered units", never "the app is secure".
   Every report ends with what was not checked.
4. **Severity follows impact, not pattern.** Say what an attacker gets.
5. **The user decides what changes.** Reports end with a question about
   which fixes to apply; nothing is changed before that.

## Voice

- The skill files are in English. The agent answers in the user's language.
- Plain words, short sentences, active voice. Technical terms stay as they
  are (`RLS`, `IDOR`, `service_role`).
- No alarm words and no hype. "Critical" is a severity level, not an adjective.
- The README is in three languages, in this order: English, Português
  (Brasil), Español. The three sections carry the same content.
- Brand lines, used only in the README and the banner: "Just Audit, Secure,
  Observe, Notify.", "Ship on Friday the 13th. Fearlessly." and "Give
  intruders the chainsaw treatment." The horror-film humor stays there; the
  reports themselves are plain.

## Output formats

**Pre-deploy check** (`skills/jason/SKILL.md` → "Output"), in this order:

1. Verdict, one of three, worded exactly: **ready to deploy**, **do not
   deploy until N item(s) are fixed**, **do not deploy**. Then one line per
   big-three item (found / clean / not applicable: reason) and the ship-gate
   line (PASS / BLOCKED: N).
2. Findings table with these columns, ordered by severity:
   `# · severity · what · where (file:line) · how to fix · effort`.
   Effort in rough time (10 min, 1 h, 1 day). One row per root cause.
   Inferred rows are marked "(inferred)" in the user's language.
3. **What I did not check**, with owner checks written as a click path plus
   the `file:line` that makes them matter.
4. Suggested fix order, ending with "which fixes should I apply?". If the
   terms of use lack the clause in 05 §5, one line says so before that question.

**Full audit** writes `security/REPORT.md` in the user's language, ordered by
severity, each finding with its fix, plus the JSON files whose shape is fixed
by `skills/jason/templates/findings.schema.json` and
`skills/jason/templates/coverage-ledger.schema.json`.

**Severity words**: critical, high, medium, low, info. Definitions live in
`skills/jason/01-AUDIT.md` (phase 4); do not restate them elsewhere.

**Secrets in output**: file, line, variable name and the key type from its
prefix, plus at most 4 more characters. Never the value
(`skills/jason/SKILL.md` ground rule 5).

**Ship-gate output** (`ship-gate.cjs`): a header line, a `Software type:` line
per module that applies, then one entry per
issue: tag (`BLOCK`, `WARN` or `WAIVED`), rule id (`SG-…`) and `file:line`,
then the message and, for a block, the fix. Then the `Checked:` and
`Not checked:` lists. It ends with a result line:
`Result: PASS — …` or `Result: BLOCKED — N blocker(s). Do not deploy. …`.
Exit code 1 means do not deploy.

## Naming

- The skill is `jason`; the product name is written **J.A.S.O.N.**, with
  dots. The repository and plugin are `llm-app-security`.
- Modules have two-digit numbers (`01`, `02`…) and are cited as "02 §6" or "01 phase 4".
- Ship-gate rule ids are `SG-` plus upper-case words (`SG-DB-NO-RLS`).

## Visual assets

There is no stylesheet or color token in the code. The only visuals are two
images:

| File | Use | Look |
|---|---|---|
| `assets/banner.webp` | Top of the README | Cream background, black heavy sans-serif "J.A.S.O.N." with typewriter-style lines, red-orange accents (chainsaw, bugs, the "13" badge), ink illustration of a masked figure cutting a cable full of bugs |
| `.claude-plugin/icon.png` | Plugin icon, 512 × 512 | Shield outline in `#38bdf8` on `#0f172a`, white padlock, "13" in a pixel font |

The banner colors above are described by eye; the icon colors were sampled
from the PNG. The banner's `alt` text repeats its words; keep it in sync if
the banner changes.
