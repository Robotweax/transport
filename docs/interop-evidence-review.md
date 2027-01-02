# Reviewing interoperability attempts

Use `tools/reconcile_interop.py` to inventory an immutable qualification
index before reviewing release evidence. Keep the CSV, decisions and
ledger in a restricted directory outside the checkout. The command writes
counts to standard output. Review even aggregate counts before sharing.

```sh
python3 tools/reconcile_interop.py "$private/index.csv" --ledger "$private/original.json"
python3 tools/reconcile_interop.py "$private/index.csv" --decisions "$private/review.json" --ledger "$private/reviewed.json"
```

The UTF-8 CSV header must be exactly

```csv
matrix_record_1_based,case_id,group,reported_status,evidence_path,review_flags,review_note
```

Number records consecutively from one. The ledger keys combine the SHA-256
of the original CSV bytes with the record number. Editing the index changes
all keys. Keep the original file and store decisions separately.

A decision file is a JSON array. Replace the illustrative keys below with
full keys from the ledger. A rerun may supersede an earlier attempt for the
same group and case. A repeated ID alone never selects a winner.

```json
[
  {"attempt": "<digest>:2", "scope": "rerun", "supersedes": "<digest>:1"},
  {"attempt": "<digest>:3", "scope": "reused", "supersedes": null}
]
```

Omitted attempts remain pending unless superseded. Use `excluded` for a
documented exclusion. Keep its justification in the restricted review.
The summary separates reported PASS, FAIL, BLOCKED and NOT-TESTED counts
within each scope. Only PASS or FAIL rows with evidence paths and no
unresolved flags beyond a repeated ID can enter rerun or reused counts.

This inventory does not inspect the files referenced by the CSV. Raw ABI,
control, decoder and endurance results still need independent comparison
before any release decision. Never count the reported totals as RC passes.
