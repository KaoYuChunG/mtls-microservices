# Branch promotion

The repository uses three long-lived branches:

- `dev`: active development and integration branch.
- `uat`: reviewed changes undergoing or running in UAT validation.
- `main`: production baseline.

Promote changes only in this direction:

```text
dev -> uat -> main
```

## Merge policy

- Merge implementation changes into `dev` after local tests and security checks.
- Open a pull request from `dev` to `uat`; merge only after UAT tests pass.
- Open a pull request from `uat` to `main`; merge only after UAT acceptance,
  production readiness review, and required checks pass.
- Do not push private keys or secret values in any branch.
- Protect `uat` and `main` with required status checks and disallow direct pushes
  once repository administrator permissions are configured.

## Rollback

For a bad UAT or production promotion, revert or promote the last known-good
commit back through the same PR flow. Do not roll back by reintroducing local
test certificates, trust-all settings, or development SAN values.
