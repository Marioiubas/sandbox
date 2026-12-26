# Witness files, `broker.witness/v1` (ADR-087)

A witness is a machine that follows the audit logs of other hosts and that those
hosts cannot write to. It can then say whose log a receipt is in, since when, and
whether that log was ever changed. **Nothing here is signed.**

## Set it up

Install `broker` on the witness; `brokerd` does not have to run there. Give it a
way to run `broker` on each host, for example ssh with a key that may do nothing
else.

```bash
broker witness enrol --dir ~/witness --host build-1 -- ssh -o BatchMode=yes build-1 broker
```

This prints the genesis of the host's log. Compare it with `broker audit
tree-head` on the host itself. Then look again regularly, for example every five
minutes from cron:

```bash
broker witness update --dir ~/witness --host build-1 -- ssh -o BatchMode=yes build-1 broker
```

| Exit | Meaning |
|---|---|
| 0 | The log is as it was, or it grew and nothing before changed |
| 1 | It contradicts what was witnessed. This is remembered for good |
| 2 | No usable answer. Nothing was recorded |

`broker witness status --dir ~/witness --max-age 900` lists every host. It exits
with 1 if one contradicted itself, has an unusable file or was not seen for 900
seconds. `--json` prints the same for a monitoring system.

## Check a receipt

On the host, prove the receipt against a size the witness has seen (`size` in
`broker witness status --json`):

```bash
broker receipt prove receipt.json --size 1234 > proof.json
```

On the witness, with the challenge you put on the request:

```bash
broker receipt verify receipt.json --proof proof.json --witnessed ~/witness --host build-1 --challenge c0c0…
```

It is accepted only if the receipt is in the log known as `build-1` and that log
never contradicted itself. The output says by when the witness saw a log that has
it, and when it last saw one that did not.

## The file

`<dir>/<host>.witness` has one JSON object per line, oldest first. An example is
[`build-1.witness`](build-1.witness).

| Field | Meaning |
|---|---|
| `version` | `broker.witness/v1` |
| `host` | The witness's name for the host: 1 to 64 of `a-z 0-9 . -` |
| `asked`, `at` | When the witness asked, and when it had the whole answer. Unix seconds, by its own clock |
| `genesis`, `size`, `root` | The tree head the host showed (`broker.tree-head/v1`) |
| `contradiction` | Only on the last line: `another_log`, `rolled_back` or `rewritten` |

- Unknown fields, another order in time, a log that shrinks, or lines after a
  contradiction make the file invalid.
- Of the looks at one size, the first and the last are kept.
- The file and its directory must belong to the user who runs `broker`, and nobody
  else may write them.

## Limits

- The file convinces whoever trusts the witness's machine and the channel it asks
  over. It is no proof for anybody else.
- A host writes its own log. The witness shows that rows were not changed after it
  saw them, not that they were true.
- What is changed and changed back between two looks is not seen.
- Restoring a host from a backup is a contradiction too, and so is a log that lost
  its last rows when the power failed. Enrol the host under a new name.
