## Updating a workflow action

The actions these workflows use are recorded in `actions.lock`, GitHub's [workflow dependency lockfile](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles), and every action a workflow uses must be listed there. After adding or changing a `uses:` line, regenerate it with the `actions-lock` GitHub CLI extension ([how-to](https://docs.github.com/en/actions/how-tos/secure-your-work/lock-workflow-dependencies)) and commit it with the workflow change:

```shell
gh extension install github/gh-actions-lock   # once
gh actions-lock
```
